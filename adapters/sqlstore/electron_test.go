package sqlstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/electron"
	"github.com/Plain-Org/plain-auth/plugins/phonenumber"
	"github.com/Plain-Org/plain-auth/schema"
	"golang.org/x/oauth2"
)

// Desktop codes are verification rows another runtime can read: one take
// spends every row under a code and returns the newest live value, even
// under concurrent takes; finishing a sign-in needs the issuing browser
// session to be live and owned by the account, which may not be banned.
func TestElectronCodesAndLogin(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ddl, err := schema.Generate(dialect, []string{"admin"})
			must(err)
			s, err := OpenWithSchema(ctx, dialect, organizationTestDSN(t, dialect), ddl)
			must(err)
			defer s.Close()
			now := time.Now().UTC().Truncate(time.Second)
			// Save, find and take a code once.
			must(s.SaveElectronCode(ctx, "code-1", `{"userId":"u"}`, now, now.Add(time.Minute)))
			var identifier, id string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "id","identifier" FROM "verification" WHERE "identifier"=?`), "electron:code-1").Scan(&id, &identifier))
			if id != electron.RecordID("code-1") {
				t.Fatal("the row ID is", id)
			}
			if found, value, _, err := s.FindElectronCode(ctx, "code-1", now); err != nil || found != id || value != `{"userId":"u"}` {
				t.Fatal("find answered", found, value, err)
			}
			if _, _, _, err := s.FindElectronCode(ctx, "CODE-1", now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("a code in another case was found", err)
			}
			if value, err := s.TakeElectronCode(ctx, "code-1", now); err != nil || value != `{"userId":"u"}` {
				t.Fatal("take answered", value, err)
			}
			if _, err := s.TakeElectronCode(ctx, "code-1", now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("a spent code was taken again", err)
			}
			// An expired code is removed and refused.
			must(s.SaveElectronCode(ctx, "old", "v", now.Add(-2*time.Minute), now.Add(-time.Minute)))
			if _, err := s.TakeElectronCode(ctx, "old", now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("an expired code was taken", err)
			}
			// Concurrent takes spend a code once.
			must(s.SaveElectronCode(ctx, "race", "won", now, now.Add(time.Minute)))
			var wg sync.WaitGroup
			var mu sync.Mutex
			wins := 0
			for range 8 {
				wg.Go(func() {
					if v, err := s.TakeElectronCode(ctx, "race", now); err == nil && v == "won" {
						mu.Lock()
						wins++
						mu.Unlock()
					}
				})
			}
			wg.Wait()
			if wins != 1 {
				t.Fatal("concurrent takes spent the code", wins, "times")
			}
			// Finishing a sign-in.
			user := testUser("desk-user")
			live := func(token string) auth.StoredSession {
				return auth.StoredSession{Session: auth.Session{ID: token + "-id", Token: token, UserID: user.ID, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
			}
			browser := live("browser-token")
			must(s.CreateUser(ctx, user, "", &browser))
			app := live("app-token")
			if _, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("other-token"), app, now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("a code from another session finished", err)
			}
			if got, err := s.FinishElectronLogin(ctx, "someone-else", electron.SessionTokenHash("browser-token"), app, now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("another account's session finished", got, err)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "user" SET "banned"=? WHERE "id"=?`), true, user.ID)
			must(err)
			var api *auth.APIError
			if _, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("browser-token"), app, now); !errors.As(err, &api) || api.Code != "BANNED_USER" {
				t.Fatal("a banned account finished", err)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "user" SET "banned"=? WHERE "id"=?`), false, user.ID)
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "impersonatedBy"=? WHERE "token"=?`), "admin", "browser-token")
			must(err)
			if _, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("browser-token"), app, now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("an impersonated session handed the account over", err)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "impersonatedBy"=NULL WHERE "token"=?`), "browser-token")
			must(err)
			// An expired browser session hands nothing over.
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "expiresAt"=? WHERE "token"=?`), s.date(now.Add(-time.Minute)), "browser-token")
			must(err)
			if _, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("browser-token"), app, now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("an expired browser session handed the account over", err)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "expiresAt"=? WHERE "token"=?`), s.date(now.Add(time.Hour)), "browser-token")
			must(err)
			got, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("browser-token"), app, now)
			if err != nil || got.ID != user.ID {
				t.Fatal("a live browser session did not finish", got, err)
			}
			var stored int
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "session" WHERE "token"=?`), "app-token").Scan(&stored))
			if stored != 1 {
				t.Fatal("the app's session was not stored")
			}
		})
	}
}

// A phone number start stopped because the number is not yet verified is
// finished by that number's verification, which mints the app's code for
// its account; another number's verification in the same browser mints
// nothing.
func TestElectronPhoneVerificationFinishesStart(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ddl, err := schema.Generate("sqlite", []string{"phone-number"})
	must(err)
	store, err := OpenWithSchema(ctx, "sqlite", organizationTestDSN(t, "sqlite"), ddl)
	must(err)
	defer store.Close()
	var sms string
	phone, err := phonenumber.New(phonenumber.Options{RequireVerification: true, SendOTP: func(_ context.Context, m phonenumber.Message) error { sms = m.Code; return nil }})
	must(err)
	desktop, err := electron.New(electron.Options{})
	must(err)
	const origin, password = "https://auth.test", "a long enough password"
	a, err := auth.New(auth.Options{Store: store, BaseURL: origin, Secret: strings.Repeat("e", 32), EmailAndPassword: true, RateLimit: new(bool), Plugins: []auth.Plugin{phone, desktop}})
	must(err)
	jar := map[string]string{}
	send := func(path string, body map[string]any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", origin+"/api/auth"+path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		for name, value := range jar {
			r.AddCookie(&http.Cookie{Name: name, Value: value})
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		for _, c := range w.Result().Cookies() {
			if c.MaxAge < 0 {
				delete(jar, c.Name)
			} else {
				jar[c.Name] = c.Value
			}
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	// Three accounts whose numbers were imported unverified.
	ids := map[string]string{}
	for _, number := range []string{"+12025550151", "+12025550152", "+12025550153"} {
		email := "p" + number[1:] + "@example.test"
		status, out := send("/sign-up/email", map[string]any{"name": "Phone", "email": email, "password": password})
		if status != 200 {
			t.Fatal("sign-up answered", status, out)
		}
		ids[number] = out["user"].(map[string]any)["id"].(string)
		_, err := store.db.ExecContext(ctx, store.bind(`UPDATE "user" SET "phoneNumber"=?,"phoneNumberVerified"=? WHERE "email"=?`), number, false, email)
		must(err)
	}
	query := "?client_id=electron&state=st-phone&code_challenge=" + oauth2.S256ChallengeFromVerifier("a-pkce-verifier-that-is-long-enough-for-the-test-0123456789")
	start := func(number string) {
		t.Helper()
		clear(jar)
		if status, out := send("/sign-in/phone-number"+query, map[string]any{"phoneNumber": number, "password": password}); status != 401 || out["code"] != "PHONE_NUMBER_NOT_VERIFIED" || jar["__Secure-authn.transfer_token"] == "" {
			t.Fatal("the unverified start answered", status, out)
		}
	}
	// The number's own verification mints the code for its account.
	start("+12025550151")
	status, out := send("/phone-number/verify", map[string]any{"phoneNumber": "+12025550151", "code": sms})
	code, _ := out["electron_authorization_code"].(string)
	if status != 200 || code == "" {
		t.Fatal("the number's verification minted no code", status, out)
	}
	_, value, _, err := store.FindElectronCode(ctx, code, time.Now())
	must(err)
	var grant struct{ UserID, State string }
	must(json.Unmarshal([]byte(value), &grant))
	if grant.UserID != ids["+12025550151"] || grant.State != "st-phone" {
		t.Fatal("the code was minted for", grant)
	}
	// Another number's verification does not spend the app's request.
	start("+12025550153")
	if status, _ := send("/phone-number/send-otp", map[string]any{"phoneNumber": "+12025550152"}); status != 200 {
		t.Fatal("send-otp answered", status)
	}
	status, out = send("/phone-number/verify", map[string]any{"phoneNumber": "+12025550152", "code": sms})
	if _, minted := out["electron_authorization_code"]; status != 200 || minted || jar["__Secure-authn.transfer_token"] != "" {
		t.Fatal("another number's verification spent the app's request", status, out)
	}
}
