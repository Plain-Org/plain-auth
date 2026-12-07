package sqlstore

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"golang.org/x/oauth2"
)

// An account is keyed by its provider and the provider's account ID, and
// named by its own local ID: two providers with the same subject make two
// rows, a repeat sign-in finds the same row and user, and account routes
// take the local ID, never the provider's subject.
func TestAccountIdentityRules(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			store, err := Open(ctx, dialect, organizationTestDSN(t, dialect))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { store.Close() })
			now := time.Now().UTC().Truncate(time.Millisecond)
			person := func() auth.User {
				u := testUser(rand.Text())
				u.CreatedAt, u.UpdatedAt, u.EmailVerified = now, now, true
				return u
			}
			session := func(u auth.User) auth.StoredSession {
				s := testSession(u, rand.Text())
				s.CreatedAt, s.UpdatedAt, s.ExpiresAt = now, now, now.Add(time.Hour)
				return s
			}
			const subject = "shared-subject"
			owner := person()
			first := session(owner)
			if _, created, err := store.CompleteOAuth(ctx, "alpha", subject, auth.OAuthTokens{AccessToken: "a"}, owner, first, auth.OAuthLoginOptions{}); err != nil || !created {
				t.Fatalf("first sign-in: created %v, %v", created, err)
			}
			if _, _, err := store.CompleteOAuth(ctx, "beta", subject, auth.OAuthTokens{AccessToken: "b"}, owner, session(owner), auth.OAuthLoginOptions{LinkUserID: owner.ID, LinkSessionToken: first.Token}); err != nil {
				t.Fatal("linking the second provider:", err)
			}
			rows := func() map[string]auth.LinkedAccount {
				t.Helper()
				accounts, err := store.ListUserAccounts(ctx, owner.ID)
				if err != nil {
					t.Fatal(err)
				}
				out := map[string]auth.LinkedAccount{}
				for _, a := range accounts {
					out[a.ProviderID] = a
				}
				return out
			}
			before := rows()
			alpha, beta := before["alpha"], before["beta"]
			if len(before) != 2 || alpha.AccountID != subject || beta.AccountID != subject || alpha.ID == beta.ID || alpha.ID == subject {
				t.Fatalf("the two providers made %+v", before)
			}
			stranger := person()
			if u, created, err := store.CompleteOAuth(ctx, "alpha", subject, auth.OAuthTokens{AccessToken: "a2"}, stranger, session(stranger), auth.OAuthLoginOptions{}); err != nil || created || u.ID != owner.ID {
				t.Fatalf("a repeat sign-in resolved to %v, created %v, %v", u.ID, created, err)
			}
			if after := rows(); len(after) != 2 || after["alpha"].ID != alpha.ID {
				t.Fatalf("a repeat sign-in changed the rows: %+v", after)
			}
			resolve := func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) {
				return auth.OAuthProfile{Subject: subject, Email: owner.Email, EmailVerified: true}, nil
			}
			provider := auth.OAuthProvider{Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: "https://idp.example/authorize", TokenURL: "https://idp.example/token"}}, Resolve: resolve}
			off := false
			h, err := auth.New(auth.Options{Store: store, BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32), RateLimit: &off,
				SocialProviders: map[string]auth.OAuthProvider{"alpha": provider, "beta": provider}})
			if err != nil {
				t.Fatal(err)
			}
			call := func(method, path, body string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, "https://auth.example/api/auth"+path, strings.NewReader(body))
				r.Header.Set("Origin", "https://auth.example")
				r.Header.Set("Content-Type", "application/json")
				r.AddCookie(h.SessionCookie(first.Token, true))
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			if w := call(http.MethodGet, "/account-info?accountId="+subject, ""); w.Code != 400 || !strings.Contains(w.Body.String(), "ACCOUNT_NOT_FOUND") {
				t.Fatal("account-info took the provider subject:", w.Code, w.Body)
			}
			if w := call(http.MethodGet, "/account-info?accountId="+alpha.ID, ""); w.Code != 200 {
				t.Fatal("account-info refused the local ID:", w.Code, w.Body)
			}
			if w := call(http.MethodPost, "/unlink-account", `{"accountId":"`+subject+`"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "ACCOUNT_NOT_FOUND") {
				t.Fatal("unlink-account took the provider subject:", w.Code, w.Body)
			}
			if w := call(http.MethodPost, "/unlink-account", `{"accountId":"`+beta.ID+`"}`); w.Code != 200 {
				t.Fatal("unlink-account refused the local ID:", w.Code, w.Body)
			}
			if after := rows(); len(after) != 1 || after["alpha"].ID != alpha.ID {
				t.Fatalf("unlinking left %+v", after)
			}
		})
	}
}
