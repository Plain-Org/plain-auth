package goapi_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/memory"
)

// One DatabaseHooks value, shaped like the documented example, edits a new
// user and a profile update before they are stored, sees the stored rows
// after, and observes session, account and verification creates.
func TestDatabaseHooksExample(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	note := func(e string) { mu.Lock(); counts[e]++; mu.Unlock() }
	store := memory.New()
	var stored []string
	off := false
	auth, err := authn.New(authn.Options{
		BaseURL: "https://auth.example", Store: store, Secret: strings.Repeat("s", 32), EmailAndPassword: true, RateLimit: &off,
		Logger:               slog.New(slog.DiscardHandler),
		UserAdditionalFields: map[string]authn.UserField{"plan": {Type: authn.FieldString}},
		SendResetPassword:    func(context.Context, authn.MailLink) error { return nil },
		DatabaseHooks: authn.DatabaseHooks{
			User: authn.ModelHooks[authn.UserRecord]{
				Create: authn.OperationHooks[authn.UserRecord]{
					Before: func(_ context.Context, u *authn.UserRecord, _ *authn.HookContext) error {
						note("user-create-before")
						if u.Fields == nil {
							u.Fields = map[string]any{}
						}
						u.Fields["plan"] = "trial"
						return nil
					},
					After: func(ctx context.Context, u authn.UserRecord, _ *authn.HookContext) error {
						note("user-create-after")
						if found, err := store.FindAccountUser(ctx, u.Email); err == nil {
							stored = append(stored, "created:"+found.Email)
						}
						return nil
					},
				},
				Update: authn.OperationHooks[authn.UserRecord]{
					Before: func(_ context.Context, u *authn.UserRecord, _ *authn.HookContext) error {
						note("user-update-before")
						u.Name = strings.ToUpper(u.Name)
						return nil
					},
					After: func(_ context.Context, u authn.UserRecord, _ *authn.HookContext) error {
						note("user-update-after")
						stored = append(stored, "updated:"+u.Name)
						return nil
					},
				},
			},
			Session: authn.ModelHooks[authn.SessionRecord]{Create: authn.OperationHooks[authn.SessionRecord]{
				After: func(context.Context, authn.SessionRecord, *authn.HookContext) error {
					note("session-create")
					return nil
				},
			}},
			Account: authn.ModelHooks[authn.LinkedAccount]{Create: authn.OperationHooks[authn.LinkedAccount]{
				After: func(context.Context, authn.LinkedAccount, *authn.HookContext) error {
					note("account-create")
					return nil
				},
			}},
			Verification: authn.ModelHooks[authn.VerificationRecord]{Create: authn.OperationHooks[authn.VerificationRecord]{
				After: func(_ context.Context, v authn.VerificationRecord, _ *authn.HookContext) error {
					note("verification-create:" + v.Identifier)
					return nil
				},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}
	res := serve(t, auth, "POST", "/api/auth/sign-up/email", `{"name":"hooked","email":"hooked@example.test","password":"local fixture password"}`, h, 200)
	var session *http.Cookie
	for _, c := range res.Cookies() {
		if strings.HasSuffix(c.Name, "session_token") {
			session = c
		}
	}
	signed := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}, "Cookie": {session.Name + "=" + session.Value}}
	serve(t, auth, "POST", "/api/auth/update-user", `{"name":"renamed"}`, signed, 200)
	serve(t, auth, "POST", "/api/auth/request-password-reset", `{"email":"hooked@example.test","redirectTo":"/reset"}`, h, 200)
	read := serve(t, auth, "GET", "/api/auth/get-session", "", signed, 200)
	raw, _ := io.ReadAll(read.Body)
	var current struct{ User map[string]any }
	if json.Unmarshal(raw, &current) != nil || current.User["plan"] != "trial" || current.User["name"] != "RENAMED" {
		t.Fatalf("the hook edits were not stored: %s", raw)
	}
	want := map[string]int{"user-create-before": 1, "user-create-after": 1, "user-update-before": 1, "user-update-after": 1, "session-create": 1, "account-create": 1, "verification-create:reset-password": 1}
	mu.Lock()
	defer mu.Unlock()
	for e, n := range want {
		if counts[e] != n {
			t.Errorf("%s ran %d times, want %d (all: %v)", e, counts[e], n, counts)
		}
	}
	if !slices.Equal(stored, []string{"created:hooked@example.test", "updated:RENAMED"}) {
		t.Fatal("the after hooks did not see the stored rows:", stored)
	}
}

// Before hooks run for user, session and account creates, updates and
// deletes, before the store changes: a delete hook still finds its row.
func TestDatabaseBeforeHooksEveryWrite(t *testing.T) {
	var mu sync.Mutex
	ran := map[string]int{}
	note := func(e string) { mu.Lock(); ran[e]++; mu.Unlock() }
	store := memory.New()
	var stillStored bool
	off := false
	auth, err := authn.New(authn.Options{
		BaseURL: "https://auth.example", Store: store, Secret: strings.Repeat("s", 32), EmailAndPassword: true, RateLimit: &off, DeleteUserEnabled: true,
		Logger: slog.New(slog.DiscardHandler), SessionUpdateAge: new(time.Duration),
		DatabaseHooks: authn.DatabaseHooks{
			User: authn.ModelHooks[authn.UserRecord]{
				Create: authn.OperationHooks[authn.UserRecord]{Before: func(context.Context, *authn.UserRecord, *authn.HookContext) error { note("user-create"); return nil }},
				Update: authn.OperationHooks[authn.UserRecord]{Before: func(context.Context, *authn.UserRecord, *authn.HookContext) error { note("user-update"); return nil }},
				Delete: authn.OperationHooks[authn.UserRecord]{Before: func(ctx context.Context, u *authn.UserRecord, _ *authn.HookContext) error {
					note("user-delete")
					_, err := store.FindAccountUser(ctx, u.Email)
					stillStored = err == nil
					return nil
				}},
			},
			Session: authn.ModelHooks[authn.SessionRecord]{
				Create: authn.OperationHooks[authn.SessionRecord]{Before: func(context.Context, *authn.SessionRecord, *authn.HookContext) error {
					note("session-create")
					return nil
				}},
				Update: authn.OperationHooks[authn.SessionRecord]{Before: func(context.Context, *authn.SessionRecord, *authn.HookContext) error {
					note("session-update")
					return nil
				}},
				Delete: authn.OperationHooks[authn.SessionRecord]{Before: func(context.Context, *authn.SessionRecord, *authn.HookContext) error {
					note("session-delete")
					return nil
				}},
			},
			Account: authn.ModelHooks[authn.LinkedAccount]{
				Create: authn.OperationHooks[authn.LinkedAccount]{Before: func(context.Context, *authn.LinkedAccount, *authn.HookContext) error {
					note("account-create")
					return nil
				}},
				Update: authn.OperationHooks[authn.LinkedAccount]{Before: func(context.Context, *authn.LinkedAccount, *authn.HookContext) error {
					note("account-update")
					return nil
				}},
				Delete: authn.OperationHooks[authn.LinkedAccount]{Before: func(context.Context, *authn.LinkedAccount, *authn.HookContext) error {
					note("account-delete")
					return nil
				}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}
	cookieOf := func(res *http.Response) string {
		for _, c := range res.Cookies() {
			if strings.HasSuffix(c.Name, "session_token") && c.MaxAge >= 0 {
				return c.Name + "=" + c.Value
			}
		}
		return ""
	}
	first := cookieOf(serve(t, auth, "POST", "/api/auth/sign-up/email", `{"name":"every","email":"every@example.test","password":"local fixture password"}`, h, 200))
	second := cookieOf(serve(t, auth, "POST", "/api/auth/sign-in/email", `{"email":"every@example.test","password":"local fixture password"}`, h, 200))
	signed := func(cookie string) http.Header {
		return http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}, "Cookie": {cookie}}
	}
	// With no update age, reading the session refreshes it.
	serve(t, auth, "GET", "/api/auth/get-session", "", signed(first), 200)
	serve(t, auth, "POST", "/api/auth/update-user", `{"name":"renamed"}`, signed(first), 200)
	res := serve(t, auth, "POST", "/api/auth/change-password", `{"currentPassword":"local fixture password","newPassword":"another fixture password","revokeOtherSessions":true}`, signed(first), 200)
	current := cookieOf(res)
	if current == "" {
		current = first
	}
	serve(t, auth, "POST", "/api/auth/delete-user", `{"password":"another fixture password"}`, signed(current), 200)
	_ = second
	if !stillStored {
		t.Error("the user delete hook ran after the user was removed")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, e := range []string{"user-create", "user-update", "user-delete", "session-create", "session-update", "session-delete", "account-create", "account-update", "account-delete"} {
		if ran[e] == 0 {
			t.Errorf("the %s before hook never ran (all: %v)", e, ran)
		}
	}
}
