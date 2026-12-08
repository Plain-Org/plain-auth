package sqlstore

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/memory"
	"github.com/Plain-Org/plain-auth/plugins/emailotp"
)

// emailOTPHarness serves one instance with the email OTP plugin over HTTP
// and records every code it mails.
type emailOTPHarness struct {
	t     *testing.T
	auth  *auth.Auth
	store *Store // nil for the memory store
	mu    sync.Mutex
	sent  []emailotp.Message
}

const emailOTPOrigin = "https://otp-options.example.test"

func newEmailOTPHarness(t *testing.T, dialect string, o emailotp.Options, adjust ...func(*auth.Options)) *emailOTPHarness {
	t.Helper()
	h := &emailOTPHarness{t: t}
	var store auth.Store
	if dialect == "memory" {
		store = memory.New()
	} else {
		s, err := Open(t.Context(), dialect, organizationTestDSN(t, dialect))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		store, h.store = s, s
	}
	o.Send = func(_ context.Context, m emailotp.Message) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.sent = append(h.sent, m)
		return nil
	}
	p, err := emailotp.New(o)
	if err != nil {
		t.Fatal(err)
	}
	opts := auth.Options{Store: store, Secret: strings.Repeat("o", 40), BaseURL: emailOTPOrigin, RateLimit: new(bool), EmailAndPassword: true, Plugins: []auth.Plugin{p}}
	for _, f := range adjust {
		f(&opts)
	}
	h.auth, err = auth.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

type emailOTPAnswer struct {
	Status        int
	Code, Message string
	Cookie        string
}

func (h *emailOTPHarness) post(path string, body map[string]any, cookie string) emailOTPAnswer {
	h.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", emailOTPOrigin+"/api/auth"+path, strings.NewReader(string(raw)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", emailOTPOrigin)
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	w := httptest.NewRecorder()
	h.auth.ServeHTTP(w, r)
	var out emailOTPAnswer
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	out.Status = w.Code
	var cookies []string
	for _, c := range w.Result().Cookies() {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	out.Cookie = strings.Join(cookies, "; ")
	return out
}

// send asks for a code and returns the one mailed.
func (h *emailOTPHarness) send(email, purpose string) string {
	h.t.Helper()
	h.mu.Lock()
	before := len(h.sent)
	h.mu.Unlock()
	if got := h.post("/email-otp/send-verification-otp", map[string]any{"email": email, "type": purpose}, ""); got.Status != 200 {
		h.t.Fatal("sending a", purpose, "code answered", got)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sent) != before+1 {
		h.t.Fatal("no", purpose, "code was mailed")
	}
	return h.sent[len(h.sent)-1].OTP
}

func (h *emailOTPHarness) mailed() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sent)
}

// expire moves a stored code past its expiry.
func (h *emailOTPHarness) expire(purpose, email string) {
	h.t.Helper()
	s := h.store
	if _, err := s.db.ExecContext(h.t.Context(), s.bind(`UPDATE "verification" SET "expiresAt"=? WHERE "identifier"=?`), s.date(time.Now().Add(-time.Minute)), purpose+"-otp-"+email); err != nil {
		h.t.Fatal(err)
	}
}

func expectOTPAnswer(t *testing.T, what string, got emailOTPAnswer, status int, code, message string) {
	t.Helper()
	if got.Status != status || got.Code != code || got.Message != message {
		t.Fatalf("%s answered %d %s %q, want %d %s %q", what, got.Status, got.Code, got.Message, status, code, message)
	}
}

// With only Send set, a code is six digits, stored as the raw code with its
// attempt count, valid for five minutes, replaced by a resend, and refused
// after three wrong guesses; each refusal has its status, code and message.
func TestEmailOTPDefaults(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			h := newEmailOTPHarness(t, dialect, emailotp.Options{})
			const email = "defaults@example.test"
			code := h.send(email, "sign-in")
			if !regexp.MustCompile(`^[0-9]{6}$`).MatchString(code) {
				t.Fatalf("the default code %q is not six digits", code)
			}
			if h.store != nil {
				var value string
				var created, expires time.Time
				s := h.store
				if err := s.db.QueryRowContext(t.Context(), s.bind(`SELECT "value","createdAt","expiresAt" FROM "verification" WHERE "identifier"=?`), "sign-in-otp-"+email).Scan(&value, &created, &expires); err != nil {
					t.Fatal(err)
				}
				if value != code+":0" || expires.Sub(created) != 5*time.Minute {
					t.Fatalf("the stored code is %q valid for %v, want %q for five minutes", value, expires.Sub(created), code+":0")
				}
			}
			resent := h.send(email, "sign-in")
			if resent == code {
				t.Fatal("a resend mailed the same code")
			}
			guess := "000000"
			if resent == guess {
				guess = "111111"
			}
			for range 3 {
				expectOTPAnswer(t, "a wrong guess", h.post("/sign-in/email-otp", map[string]any{"email": email, "otp": guess}, ""), 400, "INVALID_OTP", "Invalid OTP")
			}
			expectOTPAnswer(t, "the right code after three wrong guesses", h.post("/sign-in/email-otp", map[string]any{"email": email, "otp": resent}, ""), 403, "TOO_MANY_ATTEMPTS", "Too many attempts")
			expectOTPAnswer(t, "the spent code", h.post("/sign-in/email-otp", map[string]any{"email": email, "otp": resent}, ""), 400, "INVALID_OTP", "Invalid OTP")
			if h.store != nil {
				fresh := h.send(email, "sign-in")
				h.expire("sign-in", email)
				expectOTPAnswer(t, "an expired code", h.post("/sign-in/email-otp", map[string]any{"email": email, "otp": fresh}, ""), 400, "OTP_EXPIRED", "OTP expired")
			}
		})
	}
}

// Under the default budget each of the nine email OTP routes answers three
// requests a minute from one peer and refuses the fourth with 429, and the
// plugin serves no other route; a custom budget's window frees the route
// again once it passes.
func TestEmailOTPRouteRateLimits(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite"} {
		t.Run(dialect, func(t *testing.T) {
			build := func(rule *auth.RateLimitRule) *auth.Auth {
				t.Helper()
				var store auth.Store = memory.New()
				if dialect == "sqlite" {
					s, err := Open(t.Context(), dialect, organizationTestDSN(t, dialect))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { s.Close() })
					store = s
				}
				p, err := emailotp.New(emailotp.Options{Send: func(context.Context, emailotp.Message) error { return nil }, RateLimit: rule})
				if err != nil {
					t.Fatal(err)
				}
				on := true
				a, err := auth.New(auth.Options{Store: store, Secret: strings.Repeat("o", 40), BaseURL: emailOTPOrigin, RateLimit: &on, EmailAndPassword: true, Plugins: []auth.Plugin{p}})
				if err != nil {
					t.Fatal(err)
				}
				return a
			}
			var retry int
			post := func(a *auth.Auth, path string) int {
				t.Helper()
				r := httptest.NewRequest("POST", emailOTPOrigin+"/api/auth"+path, strings.NewReader(`{"email":"limits@example.test","type":"sign-in","otp":"000000","newEmail":"next@example.test","password":"a new password here"}`))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", emailOTPOrigin)
				w := httptest.NewRecorder()
				a.ServeHTTP(w, r)
				retry, _ = strconv.Atoi(w.Header().Get("X-Retry-After"))
				return w.Code
			}
			a := build(nil)
			// The refusal's wait shows the one-minute window, which also
			// tells the plugin's rule from the built-in sign-in rule.
			for _, path := range []string{"/email-otp/send-verification-otp", "/email-otp/check-verification-otp", "/email-otp/verify-email", "/sign-in/email-otp", "/email-otp/request-password-reset", "/forget-password/email-otp", "/email-otp/reset-password", "/email-otp/request-email-change", "/email-otp/change-email"} {
				for i := range 4 {
					status := post(a, path)
					if status == 404 || i < 3 && status == 429 || i == 3 && (status != 429 || retry < 55 || retry > 60) {
						t.Fatalf("request %d to %s answered %d with a wait of %d seconds", i+1, path, status, retry)
					}
				}
			}
			for _, path := range []string{"/email-otp/create-verification-otp", "/email-otp/get-verification-otp"} {
				if status := post(a, path); status != 404 {
					t.Fatal(path, "answered", status)
				}
			}
			short := build(&auth.RateLimitRule{Max: 1, Window: 2 * time.Second})
			if first, second := post(short, "/email-otp/send-verification-otp"), post(short, "/email-otp/send-verification-otp"); first != 200 || second != 429 {
				t.Fatal("the custom budget answered", first, second)
			}
			time.Sleep(2100 * time.Millisecond)
			if status := post(short, "/email-otp/send-verification-otp"); status != 200 {
				t.Fatal("the route stayed limited after its window:", status)
			}
		})
	}
}

// With AllowedAttempts 5, every route that judges a code takes five wrong
// guesses, then refuses the right code with TOO_MANY_ATTEMPTS and treats it
// as spent; an expired code answers OTP_EXPIRED on each.
func TestEmailOTPAllowedAttempts(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			h := newEmailOTPHarness(t, dialect, emailotp.Options{AllowedAttempts: 5, GenerateOTP: func(context.Context, string, auth.EmailOTPPurpose) (string, error) {
				return "123456", nil
			}})
			const email = "attempts@example.test"
			if got := h.post("/sign-up/email", map[string]any{"name": "Attempts", "email": email, "password": "attempts password"}, ""); got.Status != 200 {
				t.Fatal("sign-up answered", got)
			}
			for _, route := range []struct {
				path, purpose string
				body          map[string]any
			}{
				{"/email-otp/check-verification-otp", "sign-in", map[string]any{"type": "sign-in"}},
				{"/sign-in/email-otp", "sign-in", map[string]any{}},
				{"/email-otp/verify-email", "email-verification", map[string]any{}},
				{"/email-otp/reset-password", "forget-password", map[string]any{"password": "a new password here"}},
			} {
				submit := func(otp string) emailOTPAnswer {
					body := map[string]any{"email": email, "otp": otp}
					for k, v := range route.body {
						body[k] = v
					}
					return h.post(route.path, body, "")
				}
				h.send(email, route.purpose)
				for range 5 {
					expectOTPAnswer(t, route.path+" with a wrong guess", submit("999999"), 400, "INVALID_OTP", "Invalid OTP")
				}
				expectOTPAnswer(t, route.path+" with the right code after five wrong guesses", submit("123456"), 403, "TOO_MANY_ATTEMPTS", "Too many attempts")
				expectOTPAnswer(t, route.path+" with the spent code", submit("123456"), 400, "INVALID_OTP", "Invalid OTP")
				if h.store != nil {
					h.send(email, route.purpose)
					h.expire(route.purpose, email)
					expectOTPAnswer(t, route.path+" with an expired code", submit("123456"), 400, "OTP_EXPIRED", "OTP expired")
				}
			}
		})
	}
}

// Without ChangeEmail, a signed-in account cannot request or complete an
// email change by code, and nothing is mailed.
func TestEmailOTPChangeEmailDisabledByDefault(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			h := newEmailOTPHarness(t, dialect, emailotp.Options{})
			const email = "change-off@example.test"
			signedUp := h.post("/sign-up/email", map[string]any{"name": "Change", "email": email, "password": "change password here"}, "")
			if signedUp.Status != 200 || signedUp.Cookie == "" {
				t.Fatal("sign-up answered", signedUp)
			}
			before := h.mailed()
			expectOTPAnswer(t, "request-email-change", h.post("/email-otp/request-email-change", map[string]any{"newEmail": "new@example.test"}, signedUp.Cookie), 400, "", "Change email with OTP is disabled")
			expectOTPAnswer(t, "change-email", h.post("/email-otp/change-email", map[string]any{"newEmail": "new@example.test", "otp": "123456"}, signedUp.Cookie), 400, "", "Change email with OTP is disabled")
			if h.mailed() != before {
				t.Fatal("a disabled email change mailed a code")
			}
		})
	}
}

// A reuse resend mails the same code and extends its expiry; once the code's
// wrong guesses are spent, or it has expired, a resend mails a fresh code
// that works while the old one is refused. Plain and encrypted storage.
func TestEmailOTPReuseResends(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		for _, storage := range []string{"plain", "encrypted"} {
			t.Run(dialect+"/"+storage, func(t *testing.T) {
				var mu sync.Mutex
				n := 0
				h := newEmailOTPHarness(t, dialect, emailotp.Options{ResendStrategy: "reuse", StoreOTP: storage, GenerateOTP: func(context.Context, string, auth.EmailOTPPurpose) (string, error) {
					mu.Lock()
					defer mu.Unlock()
					n++
					return strings.Repeat(string(rune('0'+n)), 6), nil
				}})
				signIn := func(email, otp string) emailOTPAnswer {
					return h.post("/sign-in/email-otp", map[string]any{"email": email, "otp": otp}, "")
				}
				// The same code comes back, valid again for the full lifetime.
				const email = "reuse@example.test"
				first := h.send(email, "sign-in")
				if h.store != nil {
					s := h.store
					if _, err := s.db.ExecContext(t.Context(), s.bind(`UPDATE "verification" SET "expiresAt"=? WHERE "identifier"=?`), s.date(time.Now().Add(time.Minute)), "sign-in-otp-"+email); err != nil {
						t.Fatal(err)
					}
				}
				if again := h.send(email, "sign-in"); again != first {
					t.Fatalf("a reuse resend mailed %q, want %q", again, first)
				}
				if h.store != nil {
					var expires time.Time
					s := h.store
					if err := s.db.QueryRowContext(t.Context(), s.bind(`SELECT "expiresAt" FROM "verification" WHERE "identifier"=?`), "sign-in-otp-"+email).Scan(&expires); err != nil {
						t.Fatal(err)
					}
					if time.Until(expires) < 4*time.Minute {
						t.Fatal("a reuse resend did not extend the code's expiry:", time.Until(expires))
					}
				}
				// Spent wrong guesses: a fresh code.
				for range 3 {
					expectOTPAnswer(t, "a wrong guess", signIn(email, "000000"), 400, "INVALID_OTP", "Invalid OTP")
				}
				fresh := h.send(email, "sign-in")
				if fresh == first {
					t.Fatal("a resend after the guesses were spent reused the code")
				}
				expectOTPAnswer(t, "the exhausted code", signIn(email, first), 400, "INVALID_OTP", "Invalid OTP")
				if got := signIn(email, fresh); got.Status != 200 {
					t.Fatal("the fresh code did not sign in", got)
				}
				// Expired: a fresh code.
				if h.store != nil {
					const later = "expired-reuse@example.test"
					old := h.send(later, "sign-in")
					h.expire("sign-in", later)
					renewed := h.send(later, "sign-in")
					if renewed == old {
						t.Fatal("a resend after expiry reused the code")
					}
					expectOTPAnswer(t, "the expired code", signIn(later, old), 400, "INVALID_OTP", "Invalid OTP")
					if got := signIn(later, renewed); got.Status != 200 {
						t.Fatal("the code mailed after expiry did not sign in", got)
					}
				}
			})
		}
	}
}

// A code reset whose session revocation fails inside the store transaction
// changes nothing: the old password still signs in and the same code then
// resets it.
func TestEmailOTPResetFailureKeepsPassword(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, "sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var sent []emailotp.Message
	p, err := emailotp.New(emailotp.Options{Send: func(_ context.Context, m emailotp.Message) error { sent = append(sent, m); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(auth.Options{Store: s, Secret: strings.Repeat("o", 40), BaseURL: emailOTPOrigin, RateLimit: new(bool), EmailAndPassword: true, RevokeSessionsOnPasswordReset: true, Plugins: []auth.Plugin{p}})
	if err != nil {
		t.Fatal(err)
	}
	h := &emailOTPHarness{t: t, auth: a, store: s}
	const email = "reset-fail@example.test"
	if got := h.post("/sign-up/email", map[string]any{"name": "Reset", "email": email, "password": "the old password"}, ""); got.Status != 200 {
		t.Fatal("sign-up answered", got)
	}
	if got := h.post("/email-otp/send-verification-otp", map[string]any{"email": email, "type": "forget-password"}, ""); got.Status != 200 || len(sent) != 1 {
		t.Fatal("no reset code was sent", got)
	}
	code := sent[0].OTP
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER block_revocation BEFORE DELETE ON "session" BEGIN SELECT RAISE(ABORT, 'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if got := h.post("/email-otp/reset-password", map[string]any{"email": email, "otp": code, "password": "the new password"}, ""); got.Status < 500 {
		t.Fatal("a reset whose revocation failed answered", got)
	}
	if got := h.post("/sign-in/email", map[string]any{"email": email, "password": "the old password"}, ""); got.Status != 200 {
		t.Fatal("a failed reset changed the password", got)
	}
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER block_revocation`); err != nil {
		t.Fatal(err)
	}
	if got := h.post("/email-otp/reset-password", map[string]any{"email": email, "otp": code, "password": "the new password"}, ""); got.Status != 200 {
		t.Fatal("the code did not reset after the failure", got)
	}
	if got := h.post("/sign-in/email", map[string]any{"email": email, "password": "the new password"}, ""); got.Status != 200 {
		t.Fatal("the new password did not sign in", got)
	}
}

// Checking a sign-in code leaves it usable: the same code then signs in
// once, and a second sign-in with it is refused.
func TestEmailOTPCheckThenSignIn(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			h := newEmailOTPHarness(t, dialect, emailotp.Options{})
			const email = "check@example.test"
			if got := h.post("/sign-up/email", map[string]any{"name": "Check", "email": email, "password": "check password here"}, ""); got.Status != 200 {
				t.Fatal("sign-up answered", got)
			}
			code := h.send(email, "sign-in")
			if got := h.post("/email-otp/check-verification-otp", map[string]any{"email": email, "type": "sign-in", "otp": code}, ""); got.Status != 200 {
				t.Fatal("the check answered", got)
			}
			if got := h.post("/sign-in/email-otp", map[string]any{"email": email, "otp": code}, ""); got.Status != 200 || got.Cookie == "" {
				t.Fatal("the checked code did not sign in", got)
			}
			expectOTPAnswer(t, "a second sign-in with the code", h.post("/sign-in/email-otp", map[string]any{"email": email, "otp": code}, ""), 400, "INVALID_OTP", "Invalid OTP")
		})
	}
}

// last returns the most recent mail.
func (h *emailOTPHarness) last() emailotp.Message {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sent) == 0 {
		h.t.Fatal("nothing was mailed")
	}
	return h.sent[len(h.sent)-1]
}

// session reads GET /get-session with cookie.
func (h *emailOTPHarness) session(cookie string) map[string]any {
	h.t.Helper()
	r := httptest.NewRequest("GET", emailOTPOrigin+"/api/auth/get-session", nil)
	r.Header.Set("Cookie", cookie)
	w := httptest.NewRecorder()
	h.auth.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

// The send route refuses a change-email type with the other runtime's
// message, an unknown type before the address, and a malformed address;
// it mails a verification or reset code only to a registered address, and
// a sign-in code to anyone while sign-up is allowed.
func TestEmailOTPSendRoute(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			h := newEmailOTPHarness(t, dialect, emailotp.Options{})
			if got := h.post("/sign-up/email", map[string]any{"name": "Send", "email": "send@example.test", "password": "send password here"}, ""); got.Status != 200 {
				t.Fatal("sign-up answered", got)
			}
			before := h.mailed()
			send := func(email, purpose string) emailOTPAnswer {
				return h.post("/email-otp/send-verification-otp", map[string]any{"email": email, "type": purpose}, "")
			}
			expectOTPAnswer(t, "change-email type", send("send@example.test", "change-email"), 400, "", "Invalid OTP type")
			expectOTPAnswer(t, "unknown type", send("not-an-email", "bogus"), 400, "VALIDATION_ERROR", `[body.type] Invalid option: expected one of "email-verification"|"sign-in"|"forget-password"|"change-email"`)
			expectOTPAnswer(t, "malformed address", send("not-an-email", "sign-in"), 400, "INVALID_EMAIL", "Invalid email")
			// A missing or non-string type gets the enum's message too, and the
			// body's issues are reported together.
			const typeIssue = `[body.type] Invalid option: expected one of "email-verification"|"sign-in"|"forget-password"|"change-email"`
			expectOTPAnswer(t, "missing type", h.post("/email-otp/send-verification-otp", map[string]any{"email": "send@example.test"}, ""), 400, "VALIDATION_ERROR", typeIssue)
			expectOTPAnswer(t, "numeric type", h.post("/email-otp/send-verification-otp", map[string]any{"email": "send@example.test", "type": 5}, ""), 400, "VALIDATION_ERROR", typeIssue)
			expectOTPAnswer(t, "empty body", h.post("/email-otp/send-verification-otp", map[string]any{}, ""), 400, "VALIDATION_ERROR", "[body.email] Invalid input: expected string, received undefined; "+typeIssue)
			expectOTPAnswer(t, "check without a code", h.post("/email-otp/check-verification-otp", map[string]any{"email": "send@example.test", "type": "sign-in"}, ""), 400, "VALIDATION_ERROR", "[body.otp] Invalid input: expected string, received undefined")
			if h.mailed() != before {
				t.Fatal("a refused request mailed a code")
			}
			for _, purpose := range []string{"forget-password", "email-verification"} {
				expectOTPAnswer(t, purpose, send("SEND@Example.test", purpose), 200, "", "")
				if m := h.last(); h.mailed() != before+1 || m.Email != "send@example.test" || string(m.Type) != purpose || len(m.OTP) != 6 {
					t.Fatal("the code was not mailed to the registered address", purpose, m)
				}
				before++
				expectOTPAnswer(t, purpose+" for nobody", send("nobody@example.test", purpose), 200, "", "")
				if h.mailed() != before {
					t.Fatal("a code was mailed to an address with no account", purpose)
				}
			}
			if h.store != nil {
				var rows int
				if err := h.store.db.QueryRowContext(t.Context(), h.store.bind(`SELECT COUNT(*) FROM "verification" WHERE "identifier" LIKE ?`), "%nobody@example.test%").Scan(&rows); err != nil || rows != 0 {
					t.Fatal("a code was stored for an address with no account", rows, err)
				}
			}
			expectOTPAnswer(t, "sign-in for nobody", send("nobody@example.test", "sign-in"), 200, "", "")
			if m := h.last(); h.mailed() != before+1 || m.Email != "nobody@example.test" || string(m.Type) != "sign-in" {
				t.Fatal("a sign-in code was not mailed to a new address", m)
			}
		})
	}
}

// The email change routes need a session and the feature, refuse a
// malformed or unchanged address, judge the current-address proof when it
// is required, mail the change code only to a free new address, and change
// the address with a code bound to the requesting account, reissuing the
// same session's cookies.
func TestEmailOTPEmailChangeRoutes(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			h := newEmailOTPHarness(t, dialect, emailotp.Options{ChangeEmail: emailotp.ChangeOptions{Enabled: true, VerifyCurrentEmail: true}},
				func(o *auth.Options) { o.SessionCookieCache = &auth.SessionCookieCacheOptions{} })
			signUp := func(email string) string {
				t.Helper()
				got := h.post("/sign-up/email", map[string]any{"name": "Mover", "email": email, "password": "mover password here"}, "")
				if got.Status != 200 || got.Cookie == "" {
					t.Fatal("sign-up answered", got)
				}
				return got.Cookie
			}
			mover := signUp("mover@example.test")
			signUp("held@example.test")
			request := func(body map[string]any, cookie string) emailOTPAnswer {
				return h.post("/email-otp/request-email-change", body, cookie)
			}
			before := h.mailed()
			expectOTPAnswer(t, "no session", request(map[string]any{"newEmail": "next@example.test", "otp": "123456"}, ""), 401, "UNAUTHORIZED", "Unauthorized")
			expectOTPAnswer(t, "malformed", request(map[string]any{"newEmail": "not-an-email", "otp": "123456"}, mover), 400, "INVALID_EMAIL", "Invalid email")
			expectOTPAnswer(t, "unchanged", request(map[string]any{"newEmail": "MOVER@example.test", "otp": "123456"}, mover), 400, "", "Email is the same")
			expectOTPAnswer(t, "no proof", request(map[string]any{"newEmail": "next@example.test"}, mover), 400, "", "OTP is required to verify current email")
			expectOTPAnswer(t, "wrong proof", request(map[string]any{"newEmail": "next@example.test", "otp": "000000"}, mover), 400, "INVALID_OTP", "Invalid OTP")
			if h.mailed() != before {
				t.Fatal("a refused request mailed a code")
			}
			// A held destination spends the proof without mailing.
			proof := h.send("mover@example.test", "email-verification")
			before = h.mailed()
			expectOTPAnswer(t, "held destination", request(map[string]any{"newEmail": "held@example.test", "otp": proof}, mover), 200, "", "")
			if h.mailed() != before {
				t.Fatal("a code was mailed to a held address")
			}
			expectOTPAnswer(t, "spent proof", request(map[string]any{"newEmail": "next@example.test", "otp": proof}, mover), 400, "INVALID_OTP", "Invalid OTP")
			proof = h.send("mover@example.test", "email-verification")
			before = h.mailed()
			expectOTPAnswer(t, "free destination", request(map[string]any{"newEmail": "Next@Example.test", "otp": proof}, mover), 200, "", "")
			change := h.last()
			if h.mailed() != before+1 || change.Email != "next@example.test" || string(change.Type) != "change-email" {
				t.Fatal("the change code was not mailed to the new address", change)
			}
			if user := h.session(mover)["user"].(map[string]any); user["email"] != "mover@example.test" {
				t.Fatal("a requested change moved the account before its code", user)
			}

			changeEmail := func(body map[string]any, cookie string) emailOTPAnswer {
				return h.post("/email-otp/change-email", body, cookie)
			}
			expectOTPAnswer(t, "change without session", changeEmail(map[string]any{"newEmail": "next@example.test", "otp": change.OTP}, ""), 401, "UNAUTHORIZED", "Unauthorized")
			expectOTPAnswer(t, "change malformed", changeEmail(map[string]any{"newEmail": "not-an-email", "otp": change.OTP}, mover), 400, "INVALID_EMAIL", "Invalid email")
			expectOTPAnswer(t, "change unchanged", changeEmail(map[string]any{"newEmail": "mover@example.test", "otp": change.OTP}, mover), 400, "", "Email is the same")
			expectOTPAnswer(t, "change wrong code", changeEmail(map[string]any{"newEmail": "next@example.test", "otp": "000000"}, mover), 400, "INVALID_OTP", "Invalid OTP")
			// Another account cannot use the mover's code.
			other := signUp("other@example.test")
			expectOTPAnswer(t, "change by another account", changeEmail(map[string]any{"newEmail": "next@example.test", "otp": change.OTP}, other), 400, "INVALID_OTP", "Invalid OTP")
			moved := changeEmail(map[string]any{"newEmail": "next@example.test", "otp": change.OTP}, mover)
			expectOTPAnswer(t, "change", moved, 200, "", "")
			if token := sessionTokenOf(mover); token == "" || sessionTokenOf(moved.Cookie) != token {
				t.Fatal("the change did not reissue the same session's cookie", mover, moved.Cookie)
			}
			if user := h.session(moved.Cookie)["user"].(map[string]any); user["email"] != "next@example.test" || user["emailVerified"] != true {
				t.Fatal("the session does not show the new verified address", user)
			}
			expectOTPAnswer(t, "replayed code", changeEmail(map[string]any{"newEmail": "elsewhere@example.test", "otp": change.OTP}, moved.Cookie), 400, "INVALID_OTP", "Invalid OTP")

			// A destination registered after its code was mailed is refused,
			// and the code is spent.
			proof = h.send("next@example.test", "email-verification")
			expectOTPAnswer(t, "second request", request(map[string]any{"newEmail": "late@example.test", "otp": proof}, moved.Cookie), 200, "", "")
			late := h.last()
			signUp("late@example.test")
			expectOTPAnswer(t, "taken destination", changeEmail(map[string]any{"newEmail": "late@example.test", "otp": late.OTP}, moved.Cookie), 400, "", "Email already in use")
			expectOTPAnswer(t, "retried taken destination", changeEmail(map[string]any{"newEmail": "late@example.test", "otp": late.OTP}, moved.Cookie), 400, "INVALID_OTP", "Invalid OTP")

			// Without the current-address proof, a request mails the code.
			plain := newEmailOTPHarness(t, dialect, emailotp.Options{ChangeEmail: emailotp.ChangeOptions{Enabled: true}})
			cookie := plain.post("/sign-up/email", map[string]any{"name": "Plain", "email": "plain@example.test", "password": "plain password here"}, "").Cookie
			before = plain.mailed()
			expectOTPAnswer(t, "unproven request", plain.post("/email-otp/request-email-change", map[string]any{"newEmail": "plain-next@example.test", "otp": "123456"}, cookie), 200, "", "")
			if m := plain.last(); plain.mailed() != before+1 || m.Email != "plain-next@example.test" || string(m.Type) != "change-email" {
				t.Fatal("a request without the proof requirement did not mail the code", m)
			}
		})
	}
}

// sessionTokenOf returns the session token a cookie header's signed
// session_token cookie carries.
func sessionTokenOf(header string) string {
	for _, part := range strings.Split(header, "; ") {
		name, value, _ := strings.Cut(part, "=")
		if strings.HasSuffix(name, "session_token") {
			token, _, _ := strings.Cut(value, ".")
			return token
		}
	}
	return ""
}

// The reset route checks the address and the new password before it
// spends the code, replaces the credential, verifies the address, ends the
// account's sessions and calls OnPasswordReset once; the code then works
// no more.
func TestEmailOTPResetPasswordRoute(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		for _, callback := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/callback=%v", dialect, callback), func(t *testing.T) {
				var reset []string
				h := newEmailOTPHarness(t, dialect, emailotp.Options{}, func(o *auth.Options) {
					o.RevokeSessionsOnPasswordReset = true
					o.Plugins = append(o.Plugins, auth.Plugin{ID: "test-password-policy", OnValidateNewPassword: func(_ context.Context, path, password string) error {
						if path == "/email-otp/reset-password" && password == "declined-credential" {
							return &auth.APIError{Status: 400, Code: "DECLINED", Message: "Password policy declined the value"}
						}
						return nil
					}})
					if callback {
						o.OnPasswordReset = func(_ context.Context, u auth.User, _ *http.Request) error {
							reset = append(reset, u.ID)
							return nil
						}
					}
				})
				const email, old, fresh = "reset@example.test", "the old password here", "the new password here"
				signedUp := h.post("/sign-up/email", map[string]any{"name": "Reset", "email": email, "password": old}, "")
				if signedUp.Status != 200 || h.session(signedUp.Cookie)["user"].(map[string]any)["emailVerified"] != false {
					t.Fatal("sign-up answered", signedUp)
				}
				code := h.send(email, "forget-password")
				resetWith := func(address, otp, password string) emailOTPAnswer {
					return h.post("/email-otp/reset-password", map[string]any{"email": address, "otp": otp, "password": password}, "")
				}
				expectOTPAnswer(t, "malformed address", resetWith("not-an-email", code, fresh), 400, "INVALID_EMAIL", "Invalid email")
				expectOTPAnswer(t, "short password", resetWith(email, code, "short"), 400, "PASSWORD_TOO_SHORT", "Password too short")
				expectOTPAnswer(t, "long password", resetWith(email, code, strings.Repeat("x", 129)), 400, "PASSWORD_TOO_LONG", "Password too long")
				expectOTPAnswer(t, "declined password", resetWith(email, code, "declined-credential"), 400, "DECLINED", "Password policy declined the value")
				expectOTPAnswer(t, "wrong code", resetWith(email, "000000", fresh), 400, "INVALID_OTP", "Invalid OTP")
				if len(reset) != 0 {
					t.Fatal("a refused reset called OnPasswordReset")
				}
				expectOTPAnswer(t, "reset", resetWith(email, code, fresh), 200, "", "")
				if h.session(signedUp.Cookie) != nil {
					t.Fatal("the reset kept the account's session")
				}
				expectOTPAnswer(t, "old password", h.post("/sign-in/email", map[string]any{"email": email, "password": old}, ""), 401, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")
				signedIn := h.post("/sign-in/email", map[string]any{"email": email, "password": fresh}, "")
				user, _ := h.session(signedIn.Cookie)["user"].(map[string]any)
				if signedIn.Status != 200 || user["emailVerified"] != true {
					t.Fatal("the new password did not sign in to a verified account", signedIn, user)
				}
				if callback && (len(reset) != 1 || reset[0] != user["id"]) {
					t.Fatal("OnPasswordReset did not run once for the account", reset)
				}
				expectOTPAnswer(t, "replayed code", resetWith(email, code, "another new password"), 400, "INVALID_OTP", "Invalid OTP")
			})
		}
	}
}
