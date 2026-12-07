package sqlstore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/emailotp"
)

// Verifying the signed-in user's own address over /email-otp/verify-email
// refreshes the cached session view, so get-session shows the address
// verified at once. Another user's session gets no cookies. With
// AutoSignInAfterVerification the response token is the cookie's session.
func TestEmailOTPVerifyRefreshesCachedSession(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			store, err := Open(ctx, dialect, organizationTestDSN(t, dialect))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			const origin = "https://verify-cache.auth.test"
			codes := map[string]string{}
			build := func(autoSignIn bool) *auth.Auth {
				p, err := emailotp.New(emailotp.Options{AutoSignInAfterVerification: autoSignIn, Send: func(_ context.Context, m emailotp.Message) error {
					codes[m.Email] = m.OTP
					return nil
				}})
				if err != nil {
					t.Fatal(err)
				}
				a, err := auth.New(auth.Options{Store: store, BaseURL: origin, Secret: strings.Repeat("s", 32), EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, RateLimit: new(bool),
					SessionCookieCache: &auth.SessionCookieCacheOptions{Strategy: auth.SessionCacheCompact}, Plugins: []auth.Plugin{p}})
				if err != nil {
					t.Fatal(err)
				}
				return a
			}
			a := build(false)
			call := func(a *auth.Auth, method, path string, body any, cookies []*http.Cookie) *httptest.ResponseRecorder {
				t.Helper()
				var r *http.Request
				if body != nil {
					raw, _ := json.Marshal(body)
					r = httptest.NewRequest(method, origin+"/api/auth"+path, strings.NewReader(string(raw)))
					r.Header.Set("Content-Type", "application/json")
					r.Header.Set("Origin", origin)
				} else {
					r = httptest.NewRequest(method, origin+"/api/auth"+path, nil)
				}
				for _, c := range cookies {
					r.AddCookie(c)
				}
				w := httptest.NewRecorder()
				a.ServeHTTP(w, r)
				return w
			}
			// merge applies a response's Set-Cookie headers to a jar.
			merge := func(jar []*http.Cookie, w *httptest.ResponseRecorder) []*http.Cookie {
				out := map[string]*http.Cookie{}
				for _, c := range jar {
					out[c.Name] = c
				}
				for _, c := range w.Result().Cookies() {
					if c.MaxAge < 0 {
						delete(out, c.Name)
					} else {
						out[c.Name] = c
					}
				}
				jar = jar[:0:0]
				for _, c := range out {
					jar = append(jar, c)
				}
				return jar
			}
			signUp := func(email string) []*http.Cookie {
				t.Helper()
				w := call(a, "POST", "/sign-up/email", map[string]any{"name": "Verify", "email": email, "password": "verify-cache-password"}, nil)
				if w.Code != 200 {
					t.Fatal("sign-up failed", w.Code, w.Body)
				}
				return merge(nil, w)
			}
			verified := func(jar []*http.Cookie) bool {
				t.Helper()
				w := call(a, "GET", "/get-session", nil, jar)
				var body struct {
					User struct {
						EmailVerified bool `json:"emailVerified"`
					} `json:"user"`
				}
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
					t.Fatal("get-session failed", w.Code, w.Body)
				}
				return body.User.EmailVerified
			}
			send := func(a *auth.Auth, email string, jar []*http.Cookie) string {
				t.Helper()
				if w := call(a, "POST", "/email-otp/send-verification-otp", map[string]any{"email": email, "type": "email-verification"}, jar); w.Code != 200 {
					t.Fatal("send failed", w.Code, w.Body)
				}
				return codes[email]
			}

			own := signUp("own@verify-cache.test")
			if verified(own) {
				t.Fatal("a new address was already verified")
			}
			w := call(a, "POST", "/email-otp/verify-email", map[string]any{"email": "own@verify-cache.test", "otp": send(a, "own@verify-cache.test", own)}, own)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"token":null`) {
				t.Fatal("verification failed", w.Code, w.Body)
			}
			if !verified(merge(own, w)) {
				t.Fatal("the cached session still shows the address unverified")
			}

			other := signUp("other@verify-cache.test")
			signUp("third@verify-cache.test")
			w = call(a, "POST", "/email-otp/verify-email", map[string]any{"email": "third@verify-cache.test", "otp": send(a, "third@verify-cache.test", other)}, other)
			if w.Code != 200 || len(w.Result().Cookies()) != 0 {
				t.Fatal("another user's session got cookies", w.Code, w.Header().Values("Set-Cookie"))
			}

			auto := build(true)
			signUp("auto@verify-cache.test")
			w = call(auto, "POST", "/email-otp/verify-email", map[string]any{"email": "auto@verify-cache.test", "otp": send(auto, "auto@verify-cache.test", nil)}, nil)
			var body struct {
				Token *string `json:"token"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Token == nil {
				t.Fatal("auto sign-in returned no token", w.Code, w.Body)
			}
			found := false
			for _, c := range w.Result().Cookies() {
				if strings.HasSuffix(c.Name, "session_token") {
					found = strings.HasPrefix(c.Value, *body.Token+".")
				}
			}
			if !found {
				t.Fatal("the response token is not the session cookie's", w.Header().Values("Set-Cookie"))
			}
		})
	}
}
