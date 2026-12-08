package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/emailotp"
	"github.com/Plain-Org/plain-auth/plugins/magiclink"
	"github.com/Plain-Org/plain-auth/plugins/twofactor"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// instance opens one more server on the harness's database with other
// two-factor options.
func (h *factorHarness) instance(opts twofactor.Options) *auth.Auth {
	h.t.Helper()
	off := false
	a, err := auth.New(auth.Options{Store: h.store, BaseURL: "https://factor.example", Secret: "synthetic-factor-secret-0001-0123456789", EmailAndPassword: true, RateLimit: &off, Plugins: []auth.Plugin{twofactor.New(opts)}})
	if err != nil {
		h.t.Fatal(err)
	}
	return a
}

// passwordless adds a verified account without a credential password and
// returns its ID and a signed-in session cookie.
func (h *factorHarness) passwordless() (string, *http.Cookie) {
	h.t.Helper()
	ctx := h.t.Context()
	id := rand.Text()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := h.store.db.ExecContext(ctx, h.store.bind(`INSERT INTO "user" ("id","email","name","emailVerified","createdAt","updatedAt") VALUES (?,?,?,true,?,?)`), id, strings.ToLower(id)+"@passwordless.test", "Mailbox", h.store.date(now), h.store.date(now)); err != nil {
		h.t.Fatal(err)
	}
	session := auth.StoredSession{Session: auth.Session{ID: rand.Text(), Token: rand.Text(), UserID: id, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
	if err := h.store.CreateSession(ctx, session); err != nil {
		h.t.Fatal(err)
	}
	return id, h.first.SessionCookie(session.Token, true)
}

// answer posts body, requires the status and, when code is set, the error
// code of the JSON answer.
func (h *factorHarness) answer(a *auth.Auth, path string, body any, status int, code string, cookies ...*http.Cookie) {
	h.t.Helper()
	w := h.request(a, path, body, status, cookies...)
	var got struct{ Code string }
	if code != "" && (json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Code != code) {
		h.t.Fatalf("%s answered %s, want %s", path, w.Body, code)
	}
}

// Under a passwordless switch, an account without a password manages its
// factors without one, an account with a password must still send it, and a
// sent password must be a string; without a switch the password is
// required.
func TestFactorManagementPasswords(t *testing.T) {
	on, off := true, false
	withFactorDatabases(t, twofactor.Options{AllowPasswordless: true}, func(h *factorHarness) {
		t := h.t
		wide := h.first
		narrowed := h.instance(twofactor.Options{AllowPasswordless: true, TOTP: twofactor.TOTPOptions{AllowPasswordless: &off}, Backup: twofactor.BackupOptions{AllowPasswordless: &off}})
		widened := h.instance(twofactor.Options{TOTP: twofactor.TOTPOptions{AllowPasswordless: &on}, Backup: twofactor.BackupOptions{AllowPasswordless: &on}})
		strict := h.instance(twofactor.Options{})
		none := map[string]any{}
		wrong := map[string]any{"password": "not-the-credential"}

		id, session := h.passwordless()
		enabled := h.request(wide, "two-factor/enable", none, 200, session)
		var setup struct{ TOTPURI string }
		if err := json.Unmarshal(enabled.Body.Bytes(), &setup); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(setup.TOTPURI)
		if err != nil {
			t.Fatal(err)
		}
		code, err := totp.GenerateCode(u.Query().Get("secret"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		session = h.cookie(h.request(h.second, "two-factor/verify-totp", map[string]any{"code": code}, 200, session), "session_token")

		// Under the plugin-wide switch a passwordless account reads its URI and replaces its backup codes without a password.
		uri := h.request(wide, "two-factor/get-totp-uri", none, 200, session)
		var codes struct{ BackupCodes []string }
		backups := h.request(wide, "two-factor/generate-backup-codes", none, 200, session)
		if !strings.Contains(uri.Body.String(), u.Query().Get("secret")) || json.Unmarshal(backups.Body.Bytes(), &codes) != nil || len(codes.BackupCodes) != 10 {
			t.Fatal("passwordless management without a password failed", uri.Body, backups.Body)
		}
		// Each method's own switch overrides the plugin-wide one, in both directions.
		h.answer(narrowed, "two-factor/get-totp-uri", none, 400, "VALIDATION_ERROR", session)
		h.answer(narrowed, "two-factor/get-totp-uri", wrong, 400, "INVALID_PASSWORD", session)
		h.answer(narrowed, "two-factor/generate-backup-codes", none, 400, "VALIDATION_ERROR", session)
		h.answer(widened, "two-factor/get-totp-uri", none, 200, "", session)
		h.answer(widened, "two-factor/get-totp-uri", wrong, 200, "", session)
		h.answer(widened, "two-factor/generate-backup-codes", none, 200, "", session)
		h.answer(widened, "two-factor/disable", none, 400, "VALIDATION_ERROR", session)
		// A password that is sent must be a string, even where it is not needed.
		h.answer(wide, "two-factor/get-totp-uri", map[string]any{"password": nil}, 400, "VALIDATION_ERROR", session)
		h.answer(widened, "two-factor/get-totp-uri", map[string]any{"password": 5}, 400, "VALIDATION_ERROR", session)
		h.answer(wide, "two-factor/generate-backup-codes", map[string]any{"password": 5}, 400, "VALIDATION_ERROR", session)
		h.answer(wide, "two-factor/disable", map[string]any{"password": 5}, 400, "VALIDATION_ERROR", session)

		owner := h.enroll()
		// An account with a password must still send it: left out or wrong, it is refused as INVALID_PASSWORD.
		for _, a := range []*auth.Auth{wide, widened} {
			for _, path := range []string{"two-factor/get-totp-uri", "two-factor/generate-backup-codes"} {
				h.answer(a, path, none, 400, "INVALID_PASSWORD", owner.session)
				h.answer(a, path, wrong, 400, "INVALID_PASSWORD", owner.session)
			}
		}
		for _, path := range []string{"two-factor/enable", "two-factor/disable"} {
			h.answer(wide, path, none, 400, "INVALID_PASSWORD", owner.session)
			h.answer(wide, path, wrong, 400, "INVALID_PASSWORD", owner.session)
		}
		h.answer(wide, "two-factor/get-totp-uri", map[string]any{"password": nil}, 400, "VALIDATION_ERROR", owner.session)
		h.answer(widened, "two-factor/generate-backup-codes", map[string]any{"password": owner.input.Password}, 200, "", owner.session)
		// Without a passwordless switch the password is a required string field.
		for _, path := range []string{"two-factor/get-totp-uri", "two-factor/generate-backup-codes"} {
			h.answer(strict, path, none, 400, "VALIDATION_ERROR", owner.session)
			h.answer(strict, path, wrong, 400, "INVALID_PASSWORD", owner.session)
		}
		h.answer(strict, "two-factor/get-totp-uri", map[string]any{"password": owner.input.Password}, 200, "", owner.session)

		// The plugin-wide switch also lets the passwordless account disable its factor without a password.
		disabled := h.request(wide, "two-factor/disable", none, 200, session)
		if strings.TrimSpace(disabled.Body.String()) != `{"status":true}` {
			t.Fatal("passwordless disable without a password did not answer status true", disabled.Body)
		}
		var left int
		if err := h.store.db.QueryRowContext(t.Context(), h.store.bind(`SELECT count(*) FROM "twoFactor" WHERE "userId"=?`), id).Scan(&left); err != nil || left != 0 {
			t.Fatal("passwordless disable kept the factor", left, err)
		}
		var flag sql.NullBool
		if err := h.store.db.QueryRowContext(t.Context(), h.store.bind(`SELECT "twoFactorEnabled" FROM "user" WHERE "id"=?`), id).Scan(&flag); err != nil || flag.Bool {
			t.Fatal("passwordless disable left the factor enabled", err)
		}
		replaced := h.cookie(disabled, "session_token")
		if s, err := wide.GetSession(t.Context(), http.Header{"Cookie": {replaced.Name + "=" + replaced.Value}}); err != nil || s == nil || s.User.ID != id {
			t.Fatal("passwordless disable did not give the caller a new session", err)
		}
		if s, err := wide.GetSession(t.Context(), http.Header{"Cookie": {session.Name + "=" + session.Value}}); err != nil || s != nil {
			t.Fatal("passwordless disable kept the session that asked for it", err)
		}
	})
}

// Authenticator enrollment answers exactly its method, URI and backup codes
// and leaves the factor off, so a password sign-in is not challenged until
// the first code is verified.
func TestAuthenticatorEnrollmentWaitsForVerification(t *testing.T) {
	withFactorDatabases(t, twofactor.Options{}, func(h *factorHarness) {
		t := h.t
		ctx := t.Context()
		const password = "private-fixture-credential"
		email := strings.ToLower(rand.Text()) + "@example.test"
		reg, err := h.first.SignUpEmail(ctx, auth.SignUpInput{Email: email, Password: password, Name: "Mailbox"}, auth.RequestMeta{})
		if err != nil {
			t.Fatal(err)
		}
		owner := h.first.SessionCookie(reg.Token, true)
		w := h.request(h.first, "two-factor/enable", map[string]string{"password": password}, 200, owner)
		var keys map[string]json.RawMessage
		var setup struct {
			Method, TOTPURI string
			BackupCodes     []string
		}
		if json.Unmarshal(w.Body.Bytes(), &keys) != nil || json.Unmarshal(w.Body.Bytes(), &setup) != nil || len(keys) != 3 || setup.Method != "totp" || !strings.HasPrefix(setup.TOTPURI, "otpauth://totp/") || len(setup.BackupCodes) != 10 {
			t.Fatal("authenticator enrollment did not answer method totp with its URI and backup codes alone", w.Body)
		}
		login := func(a *auth.Auth) struct {
			Token             string
			TwoFactorRedirect bool
			TwoFactorMethods  []string
		} {
			var got struct {
				Token             string
				TwoFactorRedirect bool
				TwoFactorMethods  []string
			}
			_ = json.Unmarshal(h.request(a, "sign-in/email", map[string]string{"email": email, "password": password}, 200).Body.Bytes(), &got)
			return got
		}
		if between := login(h.second); between.TwoFactorRedirect || between.Token == "" {
			t.Fatal("a sign-in between enrollment and verification was challenged", between)
		}
		var on sql.NullBool
		if err := h.store.db.QueryRowContext(ctx, h.store.bind(`SELECT "twoFactorEnabled" FROM "user" WHERE "id"=?`), reg.User.ID).Scan(&on); err != nil || on.Bool {
			t.Fatal("enrollment turned the factor on before its code was verified", err)
		}
		uri, err := url.Parse(setup.TOTPURI)
		if err != nil {
			t.Fatal(err)
		}
		code, err := totp.GenerateCode(uri.Query().Get("secret"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		h.request(h.first, "two-factor/verify-totp", map[string]string{"code": code}, 200, owner)
		if after := login(h.second); !after.TwoFactorRedirect || after.Token != "" || len(after.TwoFactorMethods) != 1 || after.TwoFactorMethods[0] != "totp" {
			t.Fatal("the sign-in after verification was not challenged with totp", after)
		}
	})
}

// Delivered-code enrollment checks the password, then refuses without a
// sender and changes nothing; with a sender it answers exactly its method and
// challenges the next sign-in with otp.
func TestDeliveredEnrollmentMethod(t *testing.T) {
	withFactorDatabases(t, twofactor.Options{}, func(h *factorHarness) {
		t := h.t
		ctx := t.Context()
		const password = "private-fixture-credential"
		email := strings.ToLower(rand.Text()) + "@example.test"
		reg, err := h.first.SignUpEmail(ctx, auth.SignUpInput{Email: email, Password: password, Name: "Mailbox"}, auth.RequestMeta{})
		if err != nil {
			t.Fatal(err)
		}
		owner := h.first.SessionCookie(reg.Token, true)
		h.answer(h.first, "two-factor/enable", map[string]string{"method": "otp", "password": "not-the-credential"}, 400, "INVALID_PASSWORD", owner)
		if w := h.request(h.first, "two-factor/enable", map[string]string{"method": "otp", "password": password}, 400, owner); !strings.Contains(w.Body.String(), `"code":"OTP_NOT_CONFIGURED","message":"OTP is not available"`) {
			t.Fatal("method otp without a sender was not refused with OTP_NOT_CONFIGURED", w.Body)
		}
		var on sql.NullBool
		var rows int
		if err := h.store.db.QueryRowContext(ctx, h.store.bind(`SELECT "twoFactorEnabled" FROM "user" WHERE "id"=?`), reg.User.ID).Scan(&on); err != nil || on.Bool {
			t.Fatal("a refused delivered enrollment turned the factor on", err)
		}
		if err := h.store.db.QueryRowContext(ctx, h.store.bind(`SELECT count(*) FROM "twoFactor" WHERE "userId"=?`), reg.User.ID).Scan(&rows); err != nil || rows != 0 {
			t.Fatal("a refused delivered enrollment stored a factor record", rows, err)
		}
		if s, err := h.second.GetSession(ctx, http.Header{"Cookie": {owner.Name + "=" + owner.Value}}); err != nil || s == nil {
			t.Fatal("a refused delivered enrollment ended the session", err)
		}
		mailer := h.instance(twofactor.Options{OTP: twofactor.OTPOptions{Send: func(context.Context, twofactor.OTPMessage) error { return nil }}})
		if w := h.request(mailer, "two-factor/enable", map[string]string{"method": "otp", "password": password}, 200, owner); strings.TrimSpace(w.Body.String()) != `{"method":"otp"}` {
			t.Fatal("delivered enrollment did not answer exactly method otp", w.Body)
		}
		if login := h.request(mailer, "sign-in/email", map[string]string{"email": email, "password": password}, 200); !strings.Contains(login.Body.String(), `"twoFactorMethods":["otp"]`) {
			t.Fatal("delivered enrollment did not challenge the next sign-in with otp", login.Body)
		}
	})
}

// challenge signs u in with its password on a and returns the challenge
// cookie.
func (h *factorHarness) challenge(a *auth.Auth, u enrolledAccount) *http.Cookie {
	h.t.Helper()
	return h.cookie(h.request(a, "sign-in/email", map[string]string{"email": u.input.Email, "password": u.input.Password}, 200), "two_factor")
}

// lifetime reads how long the verification row stored under identifier
// lives.
func (h *factorHarness) lifetime(identifier string) time.Duration {
	h.t.Helper()
	var created, expires time.Time
	if err := h.store.db.QueryRowContext(h.t.Context(), h.store.bind(`SELECT "createdAt","expiresAt" FROM "verification" WHERE "identifier"=?`), identifier).Scan(&created, &expires); err != nil {
		h.t.Fatal(err)
	}
	return expires.Sub(created)
}

// Without options, backup codes are five characters, a hyphen and five more;
// a delivered code is six digits; a challenge lasts ten minutes; and a
// remembered browser lasts thirty days, renewed at each trusted sign-in.
func TestTwoFactorDefaults(t *testing.T) {
	var mu sync.Mutex
	var delivered []twofactor.OTPMessage
	capture := func(_ context.Context, m twofactor.OTPMessage) error {
		mu.Lock()
		defer mu.Unlock()
		delivered = append(delivered, m)
		return nil
	}
	withFactorDatabases(t, twofactor.Options{OTP: twofactor.OTPOptions{Send: capture}}, func(h *factorHarness) {
		t := h.t
		mu.Lock()
		delivered = nil
		mu.Unlock()
		owner := h.enroll()
		for _, c := range owner.backups {
			if len(c) != 11 || c[5] != '-' || strings.Trim(c[:5]+c[6:], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
				t.Fatalf("default backup code %q is not five characters, a hyphen and five more", c)
			}
		}
		challenge := h.challenge(h.first, owner)
		if life := h.lifetime(h.first.VerifySignedSessionToken(challenge.Value)); challenge.MaxAge != 600 || life != 10*time.Minute {
			t.Fatal("default challenge does not last ten minutes in the cookie and the store", challenge.MaxAge, life)
		}
		h.answer(h.first, "two-factor/send-otp", map[string]any{"trustDevice": "yes"}, 400, "VALIDATION_ERROR")
		h.answer(h.first, "two-factor/send-otp", map[string]any{"trustDevice": "yes"}, 400, "VALIDATION_ERROR", challenge)
		mu.Lock()
		refused := len(delivered)
		mu.Unlock()
		if refused != 0 {
			t.Fatal("a refused send-otp delivered a code")
		}
		sentReply := h.request(h.second, "two-factor/send-otp", map[string]any{"trustDevice": true}, 200, challenge)
		mu.Lock()
		sent := delivered
		mu.Unlock()
		if len(sent) != 1 || len(sent[0].Code) != 6 || strings.Trim(sent[0].Code, "0123456789") != "" {
			t.Fatal("default delivered code is not six decimal digits", sent)
		}
		delivered := h.request(h.first, "two-factor/verify-otp", map[string]any{"code": sent[0].Code}, 200, challenge)
		h.cookie(delivered, "session_token")
		// setsCookie reports whether w sets, rather than expires, the named cookie.
		setsCookie := func(w *httptest.ResponseRecorder, name string) bool {
			for _, c := range w.Result().Cookies() {
				if strings.HasSuffix(c.Name, "."+name) && c.MaxAge >= 0 {
					return true
				}
			}
			return false
		}
		if setsCookie(sentReply, "trust_device") || setsCookie(delivered, "trust_device") {
			t.Fatal("trustDevice on send-otp remembered the browser")
		}

		login := h.request(h.first, "sign-in/email", map[string]any{"email": owner.input.Email, "password": owner.input.Password, "rememberMe": false}, 200)
		challenge, marker := h.cookie(login, "two_factor"), h.cookie(login, "dont_remember")
		code, err := totp.GenerateCode(owner.secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		h.answer(h.second, "two-factor/verify-totp", map[string]any{"code": code, "trustDevice": "yes"}, 400, "VALIDATION_ERROR", challenge, marker)
		proved := h.request(h.second, "two-factor/verify-totp", map[string]any{"code": code, "trustDevice": true}, 200, challenge, marker)
		cleared := false
		for _, c := range proved.Result().Cookies() {
			cleared = cleared || strings.HasSuffix(c.Name, ".dont_remember") && c.MaxAge < 0
		}
		if !cleared {
			t.Fatal("trustDevice kept the don't-remember marker")
		}
		trust := h.cookie(proved, "trust_device")
		grant := strings.TrimPrefix(h.first.VerifySignedSessionToken(trust.Value), h.first.TrustedDeviceCookieName()+"|"+owner.userID+"|")
		if life := h.lifetime(grant); trust.MaxAge != 30*24*60*60 || life != 30*24*time.Hour {
			t.Fatal("default remembered browser does not last thirty days in the cookie and the store", trust.MaxAge, life)
		}
		again := h.request(h.first, "sign-in/email", map[string]string{"email": owner.input.Email, "password": owner.input.Password}, 200, trust)
		if strings.Contains(again.Body.String(), "twoFactorRedirect") || h.cookie(again, "trust_device").MaxAge != 30*24*60*60 {
			t.Fatal("the remembered browser did not skip the challenge and renew for thirty days", again.Body)
		}
	})
}

// With authenticators disabled, enrollment, URI reads and sign-in codes
// answer TOTP_NOT_CONFIGURED without comparing or counting a code, sign-in
// offers no authenticator, and backup codes still work.
func TestDisabledAuthenticator(t *testing.T) {
	withFactorDatabases(t, twofactor.Options{}, func(h *factorHarness) {
		t := h.t
		ctx := t.Context()
		owner := h.enroll()
		off := h.instance(twofactor.Options{TOTP: twofactor.TOTPOptions{Disabled: true}})
		const password = "private-fixture-credential"
		fresh, err := h.first.SignUpEmail(ctx, auth.SignUpInput{Email: strings.ToLower(rand.Text()) + "@example.test", Password: password, Name: "Fresh"}, auth.RequestMeta{})
		if err != nil {
			t.Fatal(err)
		}
		h.answer(off, "two-factor/enable", map[string]any{"password": password}, 400, "TOTP_NOT_CONFIGURED", h.first.SessionCookie(fresh.Token, true))
		h.answer(off, "two-factor/get-totp-uri", map[string]any{"password": owner.input.Password}, 400, "TOTP_NOT_CONFIGURED", owner.session)
		login := h.request(off, "sign-in/email", map[string]string{"email": owner.input.Email, "password": owner.input.Password}, 200)
		if !strings.Contains(login.Body.String(), `"twoFactorMethods":[]`) || !strings.Contains(login.Body.String(), `"twoFactorRedirect":true`) {
			t.Fatal("sign-in offered totp after authenticators were disabled", login.Body)
		}
		challenge := h.cookie(login, "two_factor")
		for _, at := range []time.Time{time.Now().Add(5 * time.Minute), time.Now()} {
			code, err := totp.GenerateCode(owner.secret, at)
			if err != nil {
				t.Fatal(err)
			}
			h.answer(off, "two-factor/verify-totp", map[string]any{"code": code}, 400, "TOTP_NOT_CONFIGURED", challenge)
		}
		var attempts string
		var failures int
		if err := h.store.db.QueryRowContext(ctx, h.store.bind(`SELECT "value" FROM "verification" WHERE "identifier"=?`), "2fa-attempts-"+h.first.VerifySignedSessionToken(challenge.Value)).Scan(&attempts); err != nil {
			t.Fatal(err)
		}
		if err := h.store.db.QueryRowContext(ctx, h.store.bind(`SELECT "failedVerificationCount" FROM "twoFactor" WHERE "userId"=?`), owner.userID).Scan(&failures); err != nil || attempts != "0" || failures != 0 {
			t.Fatal("a disabled authenticator counted the proof", attempts, failures, err)
		}
		h.cookie(h.request(off, "two-factor/verify-backup-code", map[string]any{"code": owner.backups[0]}, 200, challenge), "session_token")
	})
}

// midStep waits, when fewer than five seconds of the current authenticator
// period remain, for the next period, so a code drawn for a neighbouring
// period is still a neighbour when the server compares it.
func midStep(period time.Duration) time.Time {
	if left := period - time.Duration(time.Now().UnixNano())%period; left < 5*time.Second {
		time.Sleep(left)
	}
	return time.Now()
}

// A sign-in accepts a code from the period before or after the current
// one, refuses codes two periods away, and then refuses a code from a period
// earlier than the last one accepted.
func TestAuthenticatorStepWindow(t *testing.T) {
	withFactorDatabases(t, twofactor.Options{}, func(h *factorHarness) {
		t := h.t
		owner := h.enroll()
		challenge := h.challenge(h.first, owner)
		at := midStep(30 * time.Second)
		codeAt := func(offset time.Duration) map[string]any {
			code, err := totp.GenerateCode(owner.secret, at.Add(offset))
			if err != nil {
				t.Fatal(err)
			}
			return map[string]any{"code": code}
		}
		// Codes two periods away are refused.
		h.answer(h.second, "two-factor/verify-totp", codeAt(-60*time.Second), 401, "INVALID_CODE", challenge)
		h.answer(h.second, "two-factor/verify-totp", codeAt(60*time.Second), 401, "INVALID_CODE", challenge)
		h.cookie(h.request(h.second, "two-factor/verify-totp", codeAt(-30*time.Second), 200, challenge), "session_token")
		h.cookie(h.request(h.first, "two-factor/verify-totp", codeAt(30*time.Second), 200, h.challenge(h.second, owner)), "session_token")
		// A code from an earlier period than the last accepted one is refused.
		h.answer(h.second, "two-factor/verify-totp", codeAt(0), 401, "INVALID_CODE", h.challenge(h.first, owner))
	})
}

// With authenticators disabled, verify-totp checks its body and then answers
// TOTP_NOT_CONFIGURED before reading a session, challenge, factor or lockout.
// Codes from the configured period before or after the current one verify at
// enrollment and sign-in, and codes two periods away do not.
func TestTOTPProviderRefusalsAndPeriodWindow(t *testing.T) {
	withFactorDatabases(t, twofactor.Options{}, func(h *factorHarness) {
		t := h.t
		ctx := t.Context()
		const password = "private-fixture-credential"
		post := func(a *auth.Auth, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
			t.Helper()
			data, _ := json.Marshal(body)
			r := httptest.NewRequest("POST", "https://factor.example/api/auth/"+path, strings.NewReader(string(data)))
			r.Header.Set("Origin", "https://factor.example")
			r.Header.Set("Content-Type", "application/json")
			for _, c := range cookies {
				r.AddCookie(c)
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			return w
		}
		refusal := func(w *httptest.ResponseRecorder) string {
			var got struct{ Code string }
			_ = json.Unmarshal(w.Body.Bytes(), &got)
			return got.Code
		}
		off := h.instance(twofactor.Options{TOTP: twofactor.TOTPOptions{Disabled: true}})
		owner := h.enroll()
		reg, err := h.first.SignUpEmail(ctx, auth.SignUpInput{Email: strings.ToLower(rand.Text()) + "@example.test", Password: password, Name: "Bare"}, auth.RequestMeta{})
		if err != nil {
			t.Fatal(err)
		}
		bare := h.first.SessionCookie(reg.Token, true)
		code, err := totp.GenerateCode(owner.secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if w := post(off, "two-factor/verify-totp", map[string]any{}); w.Code != 400 || refusal(w) != "VALIDATION_ERROR" {
			t.Fatal("a disabled authenticator was refused before the body was checked", w.Code, w.Body)
		}
		if w := post(off, "two-factor/verify-totp", map[string]any{"code": code}); w.Code != 400 || !strings.Contains(w.Body.String(), `"message":"totp isn't configured"`) {
			t.Fatal("a disabled authenticator was not refused before the challenge was read", w.Code, w.Body)
		}
		if w := post(off, "two-factor/verify-totp", map[string]any{"code": code}, bare); w.Code != 400 || refusal(w) != "TOTP_NOT_CONFIGURED" {
			t.Fatal("a disabled authenticator was not refused before the missing factor", w.Code, w.Body)
		}
		challenge := h.challenge(h.first, owner)
		if _, err := h.store.db.ExecContext(ctx, h.store.bind(`UPDATE "twoFactor" SET "lockedUntil"=? WHERE "userId"=?`), h.store.date(time.Now().Add(time.Hour)), owner.userID); err != nil {
			t.Fatal(err)
		}
		if w := post(off, "two-factor/verify-totp", map[string]any{"code": code}, challenge); w.Code != 400 || refusal(w) != "TOTP_NOT_CONFIGURED" {
			t.Fatal("a disabled authenticator was not refused before the account lockout", w.Code, w.Body)
		}

		// The configured period sets the window, at enrollment and sign-in.
		slow := h.instance(twofactor.Options{TOTP: twofactor.TOTPOptions{Period: 45 * time.Second}})
		email := strings.ToLower(rand.Text()) + "@example.test"
		slowReg, err := slow.SignUpEmail(ctx, auth.SignUpInput{Email: email, Password: password, Name: "Slow"}, auth.RequestMeta{})
		if err != nil {
			t.Fatal(err)
		}
		slowSession := slow.SessionCookie(slowReg.Token, true)
		var setup struct{ TOTPURI string }
		if w := post(slow, "two-factor/enable", map[string]string{"password": password}, slowSession); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &setup) != nil {
			t.Fatal("authenticator enrollment failed", w.Code, w.Body)
		}
		uri, err := url.Parse(setup.TOTPURI)
		if err != nil || uri.Query().Get("period") != "45" {
			t.Fatal("the authenticator URI did not carry the configured 45-second period", setup.TOTPURI, err)
		}
		secret := uri.Query().Get("secret")
		at := midStep(45 * time.Second)
		codeAt := func(offset time.Duration) map[string]any {
			code, err := totp.GenerateCodeCustom(secret, at.Add(offset), totp.ValidateOpts{Period: 45, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
			if err != nil {
				t.Fatal(err)
			}
			return map[string]any{"code": code}
		}
		for _, offset := range []time.Duration{-90 * time.Second, 90 * time.Second} {
			if w := post(slow, "two-factor/verify-totp", codeAt(offset), slowSession); w.Code != 401 {
				t.Fatal("an enrollment code two 45-second periods away was accepted", offset, w.Code, w.Body)
			}
		}
		if w := post(slow, "two-factor/verify-totp", codeAt(-45*time.Second), slowSession); w.Code != 200 {
			t.Fatal("an enrollment code from the previous 45-second period was refused", w.Code, w.Body)
		}
		// A second enrollment accepts a code from the next period.
		nextEmail := strings.ToLower(rand.Text()) + "@example.test"
		nextReg, err := slow.SignUpEmail(ctx, auth.SignUpInput{Email: nextEmail, Password: password, Name: "Next"}, auth.RequestMeta{})
		if err != nil {
			t.Fatal(err)
		}
		var nextSetup struct{ TOTPURI string }
		nextSession := slow.SessionCookie(nextReg.Token, true)
		if w := post(slow, "two-factor/enable", map[string]string{"password": password}, nextSession); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &nextSetup) != nil {
			t.Fatal("authenticator enrollment failed", w.Code, w.Body)
		}
		nextURI, err := url.Parse(nextSetup.TOTPURI)
		if err != nil {
			t.Fatal(err)
		}
		nextCode, err := totp.GenerateCodeCustom(nextURI.Query().Get("secret"), at.Add(45*time.Second), totp.ValidateOpts{Period: 45, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err != nil {
			t.Fatal(err)
		}
		if w := post(slow, "two-factor/verify-totp", map[string]any{"code": nextCode}, nextSession); w.Code != 200 {
			t.Fatal("an enrollment code from the next 45-second period was refused", w.Code, w.Body)
		}
		signIn := func() *http.Cookie {
			return h.cookie(post(slow, "sign-in/email", map[string]string{"email": email, "password": password}), "two_factor")
		}
		slowChallenge := signIn()
		for _, offset := range []time.Duration{-90 * time.Second, 90 * time.Second} {
			if w := post(slow, "two-factor/verify-totp", codeAt(offset), slowChallenge); w.Code != 401 {
				t.Fatal("a sign-in code two 45-second periods away was accepted", offset, w.Code, w.Body)
			}
		}
		if w := post(slow, "two-factor/verify-totp", codeAt(-45*time.Second), slowChallenge); w.Code != 200 {
			t.Fatal("a sign-in code from the previous 45-second period was refused", w.Code, w.Body)
		}
		if w := post(slow, "two-factor/verify-totp", codeAt(45*time.Second), signIn()); w.Code != 200 {
			t.Fatal("a sign-in code from the next 45-second period was refused", w.Code, w.Body)
		}
	})
}

// By default ten failed proofs lock the account for fifteen minutes; with
// the lockout disabled, failed proofs neither count nor lock, and a stored
// lock is ignored.
func TestTwoFactorLockoutOptions(t *testing.T) {
	withFactorDatabases(t, twofactor.Options{}, func(h *factorHarness) {
		t := h.t
		lock := func(userID string) (int, sql.NullTime) {
			t.Helper()
			var count int
			var until sql.NullTime
			if err := h.store.db.QueryRowContext(t.Context(), h.store.bind(`SELECT "failedVerificationCount","lockedUntil" FROM "twoFactor" WHERE "userId"=?`), userID).Scan(&count, &until); err != nil {
				t.Fatal(err)
			}
			return count, until
		}
		wrong := func(a *auth.Auth, u enrolledAccount, n int) {
			t.Helper()
			challenge := h.challenge(a, u)
			for range n {
				h.answer(a, "two-factor/verify-totp", map[string]any{"code": "000000"}, 401, "INVALID_CODE", challenge)
			}
		}
		owner := h.enroll()
		wrong(h.first, owner, 4)
		wrong(h.first, owner, 4)
		wrong(h.first, owner, 2)
		code, err := totp.GenerateCode(owner.secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		h.answer(h.first, "two-factor/verify-totp", map[string]any{"code": code}, 429, "ACCOUNT_TEMPORARILY_LOCKED", h.challenge(h.first, owner))
		if count, until := lock(owner.userID); count != 10 || !until.Valid || time.Until(until.Time) < 14*time.Minute+50*time.Second || time.Until(until.Time) > 15*time.Minute+time.Second {
			t.Fatal("ten failed proofs left count", count, "and lock", until)
		}

		off := h.instance(twofactor.Options{Lockout: twofactor.LockoutOptions{Disabled: true}})
		free := h.enroll()
		for range 3 {
			wrong(off, free, 4)
		}
		if count, until := lock(free.userID); count != 0 || until.Valid {
			t.Fatal("failed proofs counted with the lockout disabled:", count, until)
		}
		if _, err := h.store.db.ExecContext(t.Context(), h.store.bind(`UPDATE "twoFactor" SET "lockedUntil"=? WHERE "userId"=?`), h.store.date(time.Now().Add(time.Hour)), free.userID); err != nil {
			t.Fatal(err)
		}
		code, err = totp.GenerateCode(free.secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		h.request(off, "two-factor/verify-totp", map[string]any{"code": code}, 200, h.challenge(off, free))
	})
}

// An enrolled account's password sign-in is challenged, while a magic link
// and an email code sign it in without a challenge, as their proofs are
// one-time codes of their own.
func TestTwoFactorChallengesCredentialSignIns(t *testing.T) {
	withFactorDatabases(t, twofactor.Options{}, func(h *factorHarness) {
		t := h.t
		owner := h.enroll()
		var mu sync.Mutex
		var links, codes []string
		links2, err := magiclink.New(magiclink.Options{Send: func(_ context.Context, m auth.MagicLinkMessage) error {
			mu.Lock()
			defer mu.Unlock()
			links = append(links, m.URL)
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		otp, err := emailotp.New(emailotp.Options{Send: func(_ context.Context, m emailotp.Message) error {
			mu.Lock()
			defer mu.Unlock()
			codes = append(codes, m.OTP)
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		a, err := auth.New(auth.Options{Store: h.store, BaseURL: "https://factor.example", Secret: "synthetic-factor-secret-0001-0123456789", EmailAndPassword: true, RateLimit: new(bool),
			Plugins: []auth.Plugin{twofactor.New(twofactor.Options{}), links2, otp}})
		if err != nil {
			t.Fatal(err)
		}
		password := h.request(a, "sign-in/email", map[string]string{"email": owner.input.Email, "password": owner.input.Password}, 200)
		if !strings.Contains(password.Body.String(), `"twoFactorRedirect":true`) || strings.Contains(password.Body.String(), `"token"`) {
			t.Fatal("a password sign-in was not challenged:", password.Body)
		}
		h.request(a, "sign-in/magic-link", map[string]string{"email": owner.input.Email}, 200)
		mu.Lock()
		link := links[len(links)-1]
		mu.Unlock()
		r := httptest.NewRequest("GET", link, nil)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 302 || strings.Contains(w.Header().Get("Location"), "two-factor") || h.cookie(w, "session_token") == nil {
			t.Fatal("a magic link sign-in was challenged or issued no session:", w.Code, w.Header())
		}
		h.request(a, "email-otp/send-verification-otp", map[string]string{"email": owner.input.Email, "type": "sign-in"}, 200)
		mu.Lock()
		code := codes[len(codes)-1]
		mu.Unlock()
		signed := h.request(a, "sign-in/email-otp", map[string]string{"email": owner.input.Email, "otp": code}, 200)
		if strings.Contains(signed.Body.String(), "twoFactorRedirect") || h.cookie(signed, "session_token") == nil {
			t.Fatal("an email code sign-in was challenged or issued no session:", signed.Body)
		}
	})
}
