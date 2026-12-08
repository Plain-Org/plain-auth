package sqlstore

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/phonenumber"
)

type phoneAnswer struct {
	Status        int
	Code, Message string
	Cookies       []string
}

// phoneHarness serves the phone plugin over HTTP and keeps the last SMS.
type phoneHarness struct {
	t     *testing.T
	store auth.Store
	auth  *auth.Auth
	mu    sync.Mutex
	last  phonenumber.Message
}

func newPhoneHarness(t *testing.T, store auth.Store, o phonenumber.Options) *phoneHarness {
	t.Helper()
	h := &phoneHarness{t: t, store: store}
	deliver := func(_ context.Context, m phonenumber.Message) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.last = m
		return nil
	}
	o.SendOTP, o.SendPasswordResetOTP = deliver, deliver
	p, err := phonenumber.New(o)
	if err != nil {
		t.Fatal(err)
	}
	h.auth, err = auth.New(auth.Options{Store: store, BaseURL: "https://phone.example.test", Secret: strings.Repeat("p", 48), RateLimit: new(bool), EmailAndPassword: true, Plugins: []auth.Plugin{p}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *phoneHarness) post(path string, body map[string]any) phoneAnswer {
	h.t.Helper()
	return h.postAs(path, body, nil)
}

// postAs posts with the session cookies a sign-in answer set.
func (h *phoneHarness) postAs(path string, body map[string]any, cookies []string) phoneAnswer {
	h.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "https://phone.example.test/api/auth"+path, strings.NewReader(string(raw)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://phone.example.test")
	for _, c := range cookies {
		name, _, _ := strings.Cut(c, ";")
		r.Header.Add("Cookie", name)
	}
	w := httptest.NewRecorder()
	h.auth.ServeHTTP(w, r)
	var out phoneAnswer
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	out.Status = w.Code
	out.Cookies = w.Result().Header.Values("Set-Cookie")
	return out
}

// sms returns the last code sent and forgets it.
func (h *phoneHarness) sms() phonenumber.Message {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.last
	h.last = phonenumber.Message{}
	return m
}

func (h *phoneHarness) stored(number string, purpose auth.PhoneOTPPurpose) *auth.PhoneOTPRecord {
	h.t.Helper()
	r, err := h.store.(auth.PhoneAccountStore).ReadPhoneOTP(h.t.Context(), number, purpose)
	if err != nil || r == nil {
		h.t.Fatal("no stored code for", number, purpose, err)
	}
	return r
}

func expectPhone(t *testing.T, what string, got phoneAnswer, status int, code, message string) {
	t.Helper()
	if got.Status != status || got.Code != code || got.Message != message {
		t.Fatalf("%s answered %d %s %q, want %d %s %q", what, got.Status, got.Code, got.Message, status, code, message)
	}
	if status >= 400 && len(got.Cookies) != 0 {
		t.Fatalf("%s set cookies on a refusal: %v", what, got.Cookies)
	}
}

// Password reset by phone refuses an unverified number's code with
// PHONE_NUMBER_PENDING_VERIFICATION (SQL stores, which can import one) and a code for a number no account
// holds with UNEXPECTED_ERROR; it checks the new password's length before
// it judges the code, so a refused length leaves the code unspent. Sign-in
// refuses an unknown number, an account without a password and an
// over-long password, and verify without sign-up on verification spends
// the code and answers FAILED_TO_UPDATE_USER.
func TestPhoneResetAndSignInBranches(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			store, _ := phoneStores(t, dialect)
			h := newPhoneHarness(t, store, phonenumber.Options{RequireVerification: true,
				SignUpOnVerification: &phonenumber.SignUpOptions{GetTempEmail: func(n string) string { return n[1:] + "@phone.test" }}})

			// A number no account holds: the reset request answers as for any
			// number and sends nothing, and its stored code cannot reset.
			const unknown = "+12025550111"
			if got := h.post("/phone-number/request-password-reset", map[string]any{"phoneNumber": unknown}); got.Status != 200 || h.sms().Code != "" {
				t.Fatal("a reset for an unknown number answered", got)
			}
			expectPhone(t, "a reset code for a number no account holds", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": unknown, "otp": h.stored(unknown, auth.PhonePasswordReset).Code, "newPassword": "a brand new password"}), 400, "UNEXPECTED_ERROR", "Unexpected error")
			expectPhone(t, "sign-in with an unknown number", h.post("/sign-in/phone-number", map[string]any{"phoneNumber": unknown, "password": "any password here"}), 401, "INVALID_PHONE_NUMBER_OR_PASSWORD", "Invalid phone number or password")

			// A phone-only account has no password to sign in with.
			const number = "+12025550112"
			if got := h.post("/phone-number/send-otp", map[string]any{"phoneNumber": number}); got.Status != 200 {
				t.Fatal("send-otp answered", got)
			}
			if got := h.post("/phone-number/verify", map[string]any{"phoneNumber": number, "code": h.sms().Code}); got.Status != 200 {
				t.Fatal("verify answered", got)
			}
			expectPhone(t, "sign-in to an account without a password", h.post("/sign-in/phone-number", map[string]any{"phoneNumber": number, "password": "any password here"}), 401, "INVALID_PHONE_NUMBER_OR_PASSWORD", "Invalid phone number or password")
			expectPhone(t, "sign-in with an over-long password", h.post("/sign-in/phone-number", map[string]any{"phoneNumber": number, "password": strings.Repeat("x", 129)}), 400, "PASSWORD_TOO_LONG", "Password too long")

			// The new password's length is checked before the code is judged.
			if got := h.post("/phone-number/request-password-reset", map[string]any{"phoneNumber": number}); got.Status != 200 {
				t.Fatal("request-password-reset answered", got)
			}
			code := h.sms().Code
			expectPhone(t, "a reset with a short password", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": code, "newPassword": "short"}), 400, "PASSWORD_TOO_SHORT", "Password too short")
			expectPhone(t, "a reset with a long password", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": code, "newPassword": strings.Repeat("x", 129)}), 400, "PASSWORD_TOO_LONG", "Password too long")
			if r := h.stored(number, auth.PhonePasswordReset); r.Code != code || r.Attempts != 0 {
				t.Fatalf("a refused length touched the code: %+v", r)
			}
			if got := h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": code, "newPassword": "a brand new password"}); got.Status != 200 {
				t.Fatal("the reset answered", got)
			}
			if got := h.post("/sign-in/phone-number", map[string]any{"phoneNumber": number, "password": "a brand new password"}); got.Status != 200 || len(got.Cookies) == 0 {
				t.Fatal("the reset password did not sign in", got)
			}
			// A reset code whose wrong guesses are spent refuses even the
			// right code; an expired one is refused as expired.
			if got := h.post("/phone-number/request-password-reset", map[string]any{"phoneNumber": number}); got.Status != 200 {
				t.Fatal("request-password-reset answered", got)
			}
			spent := h.sms().Code
			for range 3 {
				expectPhone(t, "a wrong reset code", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": "wrong", "newPassword": "another new password"}), 400, "INVALID_OTP", "Invalid OTP")
			}
			expectPhone(t, "the right reset code after the wrong guesses", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": spent, "newPassword": "another new password"}), 403, "TOO_MANY_ATTEMPTS", "Too many attempts")
			if sql, ok := store.(*Store); ok {
				if got := h.post("/phone-number/request-password-reset", map[string]any{"phoneNumber": number}); got.Status != 200 {
					t.Fatal("request-password-reset answered", got)
				}
				late := h.sms().Code
				if _, err := sql.db.ExecContext(ctx, sql.bind(`UPDATE "verification" SET "expiresAt"=? WHERE "identifier"=?`), sql.date(time.Now().Add(-time.Minute)), "phone-number-reset-"+number); err != nil {
					t.Fatal(err)
				}
				expectPhone(t, "an expired reset code", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": late, "newPassword": "another new password"}), 400, "OTP_EXPIRED", "OTP expired")
			}

			// An imported number that was never verified cannot reset the
			// account's password, which keeps working.
			if sql, ok := store.(*Store); ok {
				const imported = "+12025550114"
				up := h.post("/sign-up/email", map[string]any{"name": "Imported", "email": "imported@example.test", "password": "the imported password"})
				if up.Status != 200 {
					t.Fatal("sign-up answered", up)
				}
				if _, err := sql.db.ExecContext(ctx, sql.bind(`UPDATE "user" SET "phoneNumber"=?,"phoneNumberVerified"=? WHERE "email"=?`), imported, false, "imported@example.test"); err != nil {
					t.Fatal(err)
				}
				if got := h.post("/phone-number/request-password-reset", map[string]any{"phoneNumber": imported}); got.Status != 200 || h.sms().Code != "" {
					t.Fatal("a reset for an unverified number answered or sent", got)
				}
				expectPhone(t, "a reset for an unverified number", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": imported, "otp": h.stored(imported, auth.PhonePasswordReset).Code, "newPassword": "a brand new password"}), 400, "PHONE_NUMBER_PENDING_VERIFICATION", "Phone number requires account ownership proof")
				if got := h.post("/sign-in/email", map[string]any{"email": "imported@example.test", "password": "the imported password"}); got.Status != 200 {
					t.Fatal("the refused reset changed the password", got)
				}
			}

			// Without sign-up on verification, a new number's code is spent
			// and nothing is created.
			plain := newPhoneHarness(t, store, phonenumber.Options{})
			const fresh = "+12025550113"
			if got := plain.post("/phone-number/send-otp", map[string]any{"phoneNumber": fresh}); got.Status != 200 {
				t.Fatal("send-otp answered", got)
			}
			freshCode := plain.sms().Code
			expectPhone(t, "verify without sign-up on verification", plain.post("/phone-number/verify", map[string]any{"phoneNumber": fresh, "code": freshCode}), 500, "FAILED_TO_UPDATE_USER", "Failed to update user")
			expectPhone(t, "the spent code", plain.post("/phone-number/verify", map[string]any{"phoneNumber": fresh, "code": freshCode}), 400, "OTP_NOT_FOUND", "OTP not found")
			if _, _, err := store.(auth.PhoneAccountStore).PhoneCredential(ctx, fresh); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("verify without sign-up created an account for the number", err)
			}
		})
	}
}

// The phone number refusals answer with their status, code and message.
func TestPhoneErrorMessages(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			store, _ := phoneStores(t, dialect)
			h := newPhoneHarness(t, store, phonenumber.Options{RequireVerification: true,
				Validate:             func(_ context.Context, n string) (bool, error) { return strings.HasPrefix(n, "+1"), nil },
				SignUpOnVerification: &phonenumber.SignUpOptions{GetTempEmail: func(n string) string { return n[1:] + "@phone.test" }}})

			expectPhone(t, "a number the validator refuses", h.post("/phone-number/send-otp", map[string]any{"phoneNumber": "+442071838750"}), 400, "INVALID_PHONE_NUMBER", "Invalid phone number")
			expectPhone(t, "a sign-up carrying a phone number", h.post("/sign-up/email", map[string]any{"name": "Direct", "email": "direct@example.test", "password": "a direct password", "phoneNumber": "+12025550120"}), 400, "PHONE_NUMBER_CANNOT_BE_SET", "Phone number can only be set by verifying it")

			// One account holds the number; another cannot verify it as its own.
			const held = "+12025550121"
			if got := h.post("/phone-number/send-otp", map[string]any{"phoneNumber": held}); got.Status != 200 {
				t.Fatal("send-otp answered", got)
			}
			if got := h.post("/phone-number/verify", map[string]any{"phoneNumber": held, "code": h.sms().Code}); got.Status != 200 {
				t.Fatal("verify answered", got)
			}
			up := h.post("/sign-up/email", map[string]any{"name": "Other", "email": "other@example.test", "password": "the other password"})
			if up.Status != 200 || len(up.Cookies) == 0 {
				t.Fatal("sign-up answered", up)
			}
			expectPhone(t, "a direct phone number change", h.postAs("/update-user", map[string]any{"phoneNumber": held}, up.Cookies), 400, "PHONE_NUMBER_CANNOT_BE_UPDATED", "Phone number cannot be updated")
			if got := h.postAs("/phone-number/send-otp", map[string]any{"phoneNumber": held}, up.Cookies); got.Status != 200 {
				t.Fatal("send-otp answered", got)
			}
			expectPhone(t, "taking another account's number", h.postAs("/phone-number/verify", map[string]any{"phoneNumber": held, "code": h.sms().Code, "updatePhoneNumber": true}, up.Cookies), 400, "PHONE_NUMBER_EXIST", "Phone number already exists")

			// With verification required, an unverified number cannot sign in.
			if sql, ok := store.(*Store); ok {
				const imported = "+12025550122"
				if _, err := sql.db.ExecContext(ctx, sql.bind(`UPDATE "user" SET "phoneNumber"=?,"phoneNumberVerified"=? WHERE "email"=?`), imported, false, "other@example.test"); err != nil {
					t.Fatal(err)
				}
				expectPhone(t, "sign-in with an unverified number", h.post("/sign-in/phone-number", map[string]any{"phoneNumber": imported, "password": "the other password"}), 401, "PHONE_NUMBER_NOT_VERIFIED", "Phone number not verified")
			}
		})
	}
}

// Each phone number route allows ten requests a minute from one peer, and
// phone sign-in takes the built-in sign-in limit of three per ten seconds.
func TestPhoneRouteRateLimits(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite"} {
		t.Run(dialect, func(t *testing.T) {
			store, _ := phoneStores(t, dialect)
			p, err := phonenumber.New(phonenumber.Options{SendOTP: func(context.Context, phonenumber.Message) error { return nil }, SendPasswordResetOTP: func(context.Context, phonenumber.Message) error { return nil }})
			if err != nil {
				t.Fatal(err)
			}
			on := true
			a, err := auth.New(auth.Options{Store: store, BaseURL: "https://phone.example.test", Secret: strings.Repeat("p", 48), RateLimit: &on, EmailAndPassword: true, Plugins: []auth.Plugin{p}})
			if err != nil {
				t.Fatal(err)
			}
			post := func(path string) int {
				t.Helper()
				r := httptest.NewRequest("POST", "https://phone.example.test/api/auth"+path, strings.NewReader(`{"phoneNumber":"+12025550161","code":"000000","otp":"000000","newPassword":"a new password here","password":"a password here"}`))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", "https://phone.example.test")
				w := httptest.NewRecorder()
				a.ServeHTTP(w, r)
				return w.Code
			}
			for path, max := range map[string]int{"/phone-number/send-otp": 10, "/phone-number/verify": 10, "/phone-number/request-password-reset": 10, "/phone-number/reset-password": 10, "/sign-in/phone-number": 3} {
				for i := range max + 1 {
					if status := post(path); status == 404 || i < max && status == 429 || i == max && status != 429 {
						t.Fatalf("request %d to %s answered %d", i+1, path, status)
					}
				}
			}
		})
	}
}

// OTPLength sets the length of verification and reset codes; zero keeps
// six digits, and lengths outside 1 to 128 are refused.
func TestPhoneOTPLength(t *testing.T) {
	for _, length := range []int{-1, 129} {
		if _, err := phonenumber.New(phonenumber.Options{OTPLength: length, SendOTP: func(context.Context, phonenumber.Message) error { return nil }}); err == nil {
			t.Errorf("OTPLength %d was accepted", length)
		}
	}
	for _, tc := range []struct{ length, want int }{{0, 6}, {8, 8}} {
		store, _ := phoneStores(t, "memory")
		h := newPhoneHarness(t, store, phonenumber.Options{OTPLength: tc.length, SignUpOnVerification: &phonenumber.SignUpOptions{GetTempEmail: func(n string) string { return n[1:] + "@phone.test" }}})
		const number = "+12025550121"
		if got := h.post("/phone-number/send-otp", map[string]any{"phoneNumber": number}); got.Status != 200 {
			t.Fatal("send-otp answered", got)
		}
		code := h.sms().Code
		if len(code) != tc.want || strings.Trim(code, "0123456789") != "" {
			t.Fatalf("OTPLength %d sent %q", tc.length, code)
		}
		if got := h.post("/phone-number/verify", map[string]any{"phoneNumber": number, "code": code}); got.Status != 200 {
			t.Fatal("the code did not verify", got)
		}
		if got := h.post("/phone-number/request-password-reset", map[string]any{"phoneNumber": number}); got.Status != 200 {
			t.Fatal("request-password-reset answered", got)
		}
		reset := h.sms().Code
		if len(reset) != tc.want {
			t.Fatalf("OTPLength %d sent the reset code %q", tc.length, reset)
		}
		if got := h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": reset, "newPassword": "a brand new password"}); got.Status != 200 {
			t.Fatal("the reset code did not reset", got)
		}
	}
}

// A custom VerifyOTP judges password reset codes too: it sees the reset
// purpose, a refusal counts as a wrong guess, and a too short password is
// refused before it is asked.
func TestPhoneVerifierOnPasswordReset(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			store, _ := phoneStores(t, dialect)
			var mu sync.Mutex
			var asked []phonenumber.Message
			accept := false
			h := newPhoneHarness(t, store, phonenumber.Options{SignUpOnVerification: &phonenumber.SignUpOptions{GetTempEmail: func(n string) string { return n[1:] + "@phone.test" }},
				VerifyOTP: func(_ context.Context, m phonenumber.Message) (bool, error) {
					mu.Lock()
					defer mu.Unlock()
					asked = append(asked, m)
					return m.Purpose == auth.PhoneVerify || accept, nil
				}})
			const number = "+12025550131"
			if got := h.post("/phone-number/send-otp", map[string]any{"phoneNumber": number}); got.Status != 200 {
				t.Fatal("send-otp answered", got)
			}
			if got := h.post("/phone-number/verify", map[string]any{"phoneNumber": number, "code": h.sms().Code}); got.Status != 200 {
				t.Fatal("verify answered", got)
			}
			if got := h.post("/phone-number/request-password-reset", map[string]any{"phoneNumber": number}); got.Status != 200 {
				t.Fatal("request-password-reset answered", got)
			}
			code := h.sms().Code
			mu.Lock()
			asked = nil
			mu.Unlock()
			expectPhone(t, "a reset with a short password", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": code, "newPassword": "short"}), 400, "PASSWORD_TOO_SHORT", "Password too short")
			mu.Lock()
			if len(asked) != 0 {
				t.Fatal("the verifier was asked about a refused password")
			}
			mu.Unlock()
			expectPhone(t, "a reset the verifier refuses", h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": code, "newPassword": "a brand new password"}), 400, "INVALID_OTP", "Invalid OTP")
			if r := h.stored(number, auth.PhonePasswordReset); r.Attempts != 1 {
				t.Fatalf("the refused guess was not counted: %+v", r)
			}
			mu.Lock()
			accept = true
			mu.Unlock()
			if got := h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": code, "newPassword": "a brand new password"}); got.Status != 200 {
				t.Fatal("a reset the verifier accepts answered", got)
			}
			mu.Lock()
			if len(asked) != 2 || asked[1].Purpose != auth.PhonePasswordReset || asked[1].PhoneNumber != number || asked[1].Code != code {
				t.Fatalf("the verifier saw %+v", asked)
			}
			mu.Unlock()
			if got := h.post("/sign-in/phone-number", map[string]any{"phoneNumber": number, "password": "a brand new password"}); got.Status != 200 {
				t.Fatal("the new password did not sign in", got)
			}
		})
	}
}

// ConsumePhoneNumberOTP spends a code as verify judges it, but creates no
// account, issues no session and never calls OnVerification, even with sign
// up on verification.
func TestPhoneConsumeChangesNoAccount(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			store, _ := phoneStores(t, dialect)
			calls := 0
			h := newPhoneHarness(t, store, phonenumber.Options{
				SignUpOnVerification: &phonenumber.SignUpOptions{GetTempEmail: func(n string) string { return n[1:] + "@phone.test" }},
				OnVerification: func(context.Context, string, auth.User) error {
					calls++
					return nil
				}})
			const number = "+12025550141"
			if got := h.post("/phone-number/send-otp", map[string]any{"phoneNumber": number}); got.Status != 200 {
				t.Fatal("send-otp answered", got)
			}
			if err := h.auth.ConsumePhoneNumberOTP(ctx, number, h.sms().Code); err != nil {
				t.Fatal("the code was not consumed:", err)
			}
			if _, _, err := store.(auth.PhoneAccountStore).PhoneCredential(ctx, number); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("consuming the code created an account:", err)
			}
			if _, err := store.(auth.AccountStore).FindAccountUser(ctx, number[1:]+"@phone.test"); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("consuming the code signed someone up:", err)
			}
			if calls != 0 {
				t.Fatal("OnVerification ran", calls, "times")
			}
			if got := h.post("/phone-number/verify", map[string]any{"phoneNumber": number, "code": "000000"}); got.Status != 400 || got.Code != "OTP_NOT_FOUND" {
				t.Fatal("the consumed code was still pending:", got)
			}
		})
	}
}

// A phone reset whose credential write fails answers 500 and leaves the
// code unspent, so the same code resets the password once the store
// recovers.
func TestPhoneResetFailureKeepsCode(t *testing.T) {
	store, _ := phoneStores(t, "sqlite")
	sql := store.(*Store)
	h := newPhoneHarness(t, store, phonenumber.Options{SignUpOnVerification: &phonenumber.SignUpOptions{GetTempEmail: func(n string) string { return n[1:] + "@phone.test" }}})
	const number = "+12025550151"
	if got := h.post("/phone-number/send-otp", map[string]any{"phoneNumber": number}); got.Status != 200 {
		t.Fatal("send-otp answered", got)
	}
	if got := h.post("/phone-number/verify", map[string]any{"phoneNumber": number, "code": h.sms().Code}); got.Status != 200 {
		t.Fatal("verify answered", got)
	}
	if got := h.post("/phone-number/request-password-reset", map[string]any{"phoneNumber": number}); got.Status != 200 {
		t.Fatal("request-password-reset answered", got)
	}
	code := h.sms().Code
	ctx := t.Context()
	if _, err := sql.db.ExecContext(ctx, `CREATE TRIGGER block_credentials BEFORE INSERT ON "account" WHEN NEW."providerId"='credential' BEGIN SELECT RAISE(ABORT, 'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if got := h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": code, "newPassword": "a brand new password"}); got.Status != 500 {
		t.Fatal("a reset whose write failed answered", got)
	}
	if r := h.stored(number, auth.PhonePasswordReset); r.Code != code || r.Attempts != 0 {
		t.Fatalf("a failed reset spent or counted the code: %+v", r)
	}
	if _, err := sql.db.ExecContext(ctx, `DROP TRIGGER block_credentials`); err != nil {
		t.Fatal(err)
	}
	if got := h.post("/phone-number/reset-password", map[string]any{"phoneNumber": number, "otp": code, "newPassword": "a brand new password"}); got.Status != 200 {
		t.Fatal("the kept code did not reset", got)
	}
}
