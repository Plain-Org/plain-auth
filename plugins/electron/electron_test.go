package electron_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlstore"
	"github.com/Plain-Org/plain-auth/plugins/anonymous"
	"github.com/Plain-Org/plain-auth/plugins/electron"
	"github.com/Plain-Org/plain-auth/plugins/magiclink"
	"github.com/Plain-Org/plain-auth/plugins/phonenumber"
	"github.com/Plain-Org/plain-auth/plugins/twofactor"
	"github.com/Plain-Org/plain-auth/plugins/username"
	"github.com/Plain-Org/plain-auth/schema"
	"golang.org/x/oauth2"
)

const (
	base     = "https://auth.test"
	app      = "myapp:/"
	verifier = "a-pkce-verifier-that-is-long-enough-for-the-test-0123456789"
	password = "a long enough password"
)

var challenge = oauth2.S256ChallengeFromVerifier(verifier)

// transferQuery is the app's request a sign-in carries.
func transferQuery(state string) string {
	return url.Values{"client_id": {"electron"}, "state": {state}, "code_challenge": {challenge}}.Encode()
}

type fixture struct {
	t     *testing.T
	auth  *auth.Auth
	store *sqlstore.Store
	links []string
}

func newFixture(t *testing.T, o electron.Options, edit func(*auth.Options)) *fixture {
	t.Helper()
	store, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"anonymous", "username", "phone-number", "two-factor"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	f := &fixture{t: t, store: store}
	links, err := magiclink.New(magiclink.Options{Send: func(_ context.Context, m auth.MagicLinkMessage) error {
		f.links = append(f.links, m.URL)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	plugin, err := electron.New(o)
	if err != nil {
		t.Fatal(err)
	}
	guests, err := anonymous.New(anonymous.Options{})
	if err != nil {
		t.Fatal(err)
	}
	local := auth.OAuthProvider{Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: "https://provider.test/authorize", TokenURL: "https://provider.test/token"}},
		ExchangeCode: func(context.Context, oauth2.Config, string, string, url.Values) (*oauth2.Token, error) {
			return &oauth2.Token{AccessToken: "access"}, nil
		},
		Resolve: func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) {
			return auth.OAuthProfile{Subject: "subject", Email: "social@example.test", EmailVerified: true, Name: "Social user"}, nil
		}}
	opts := auth.Options{Store: store, BaseURL: base, Secret: strings.Repeat("e", 32), RateLimit: new(bool), EmailAndPassword: true,
		TrustedOrigins: []string{"myapp://", "https://trusted.test"}, SocialProviders: map[string]auth.OAuthProvider{"local": local},
		Plugins: []auth.Plugin{links, guests, plugin}}
	if edit != nil {
		edit(&opts)
	}
	f.auth, err = auth.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// jar keeps cookies as a browser would.
type jar map[string]string

func (j jar) merge(lines []string) {
	for _, line := range lines {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			continue
		}
		if c.MaxAge < 0 {
			delete(j, c.Name)
		} else {
			j[c.Name] = c.Value
		}
	}
}

func (j jar) header(h http.Header) http.Header {
	var parts []string
	for name, value := range j {
		parts = append(parts, name+"="+value)
	}
	if len(parts) > 0 {
		h.Set("Cookie", strings.Join(parts, "; "))
	}
	return h
}

type answer struct {
	*httptest.ResponseRecorder
	body map[string]any
}

func (a answer) code() string { s, _ := a.body["code"].(string); return s }

func (f *fixture) serve(method, path string, h http.Header, body any) answer {
	f.t.Helper()
	var raw string
	if body != nil {
		b, _ := json.Marshal(body)
		raw = string(b)
	}
	target := path
	if !strings.HasPrefix(path, "http") {
		target = base + "/api/auth" + path
	}
	r := httptest.NewRequest(method, target, strings.NewReader(raw))
	for k, v := range h {
		r.Header[k] = v
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	f.auth.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return answer{w, out}
}

func browser(j jar) http.Header { return j.header(http.Header{"Origin": {base}}) }

// redirectToken decodes the redirect cookie the web page reads.
func redirectToken(t *testing.T, w *httptest.ResponseRecorder, name string) (code, state string, cookie *http.Cookie) {
	t.Helper()
	for _, line := range w.Result().Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err != nil || c.Name != name {
			continue
		}
		raw, err := base64.URLEncoding.DecodeString(c.Value)
		var v struct{ Identifier, State string }
		if err != nil || json.Unmarshal(raw, &v) != nil {
			t.Fatal("the redirect cookie does not decode:", c.Value)
		}
		return v.Identifier, v.State, c
	}
	return "", "", nil
}

// exchange posts the code to /electron/token as the app does.
func (f *fixture) exchange(code, state, verifier string) answer {
	f.t.Helper()
	// The released client sends its scheme as "myapp:/" and a Cookie header,
	// empty while its jar is.
	return f.serve("POST", "/electron/token", http.Header{"Origin": {app}, "Cookie": {""}}, map[string]any{"token": code, "state": state, "code_verifier": verifier})
}

func (f *fixture) signUp(j jar, email string) {
	f.t.Helper()
	w := f.serve("POST", "/sign-up/email", browser(j), map[string]any{"name": "User", "email": email, "password": password})
	if w.Code != 200 {
		f.t.Fatal("sign-up answered", w.Code, w.body)
	}
	j.merge(w.Result().Header.Values("Set-Cookie"))
}

func sessionOf(lines []string) string {
	for _, line := range lines {
		if c, err := http.ParseSetCookie(line); err == nil && strings.HasSuffix(c.Name, ".session_token") && c.MaxAge >= 0 && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

// A sign-in carrying the app's request answers with a code, which the web
// page also reads from a short-lived cookie; the app exchanges it once with
// its state and verifier for a session of its own.
func TestSignInHandsCodeToApp(t *testing.T) {
	f := newFixture(t, electron.Options{}, nil)
	j := jar{}
	f.signUp(j, "desk@example.test")
	w := f.serve("POST", "/sign-in/email?"+transferQuery("st-1"), browser(jar{}), map[string]any{"email": "desk@example.test", "password": password})
	code, _ := w.body["electron_authorization_code"].(string)
	if w.Code != 200 || code == "" || w.body["token"] == nil {
		t.Fatal("the sign-in answered", w.Code, w.body)
	}
	cookieCode, cookieState, c := redirectToken(t, w.ResponseRecorder, "authn.electron")
	if c == nil || cookieCode != code || cookieState != "st-1" || c.HttpOnly || c.MaxAge != 120 || c.Path != "/" || !c.Secure {
		t.Fatalf("the redirect cookie is %+v", c)
	}
	// By default a code lasts five minutes.
	if _, _, expires, err := f.store.FindElectronCode(t.Context(), code, time.Now()); err != nil || time.Until(expires) < 4*time.Minute+50*time.Second || time.Until(expires) > 5*time.Minute+time.Second {
		t.Fatal("the default code lives until", expires, err)
	}
	got := f.exchange(code, "st-1", verifier)
	user, _ := got.body["user"].(map[string]any)
	token := sessionOf(got.Result().Header.Values("Set-Cookie"))
	if got.Code != 200 || user["email"] != "desk@example.test" || got.body["token"] == nil || token == "" || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the exchange answered", got.Code, got.body)
	}
	if again := f.exchange(code, "st-1", verifier); again.Code != 404 || again.code() != "INVALID_TOKEN" {
		t.Fatal("a spent code answered", again.Code, again.body)
	}
	session := f.serve("GET", "/get-session", http.Header{"Cookie": {"__Secure-authn.session_token=" + token}}, nil)
	if s, _ := session.body["user"].(map[string]any); session.Code != 200 || s["email"] != "desk@example.test" {
		t.Fatal("the app's session did not read", session.Code, session.body)
	}
	// The app's session is its own, and the browser keeps its session.
	browserToken := sessionOf(w.Result().Header.Values("Set-Cookie"))
	if token == browserToken {
		t.Fatal("the app was given the browser's session")
	}
	if kept := f.serve("GET", "/get-session", http.Header{"Cookie": {"__Secure-authn.session_token=" + browserToken}}, nil); kept.body["user"] == nil {
		t.Fatal("the browser lost its session to the app", kept.body)
	}
	// Without the app's request a sign-in mints nothing.
	plain := f.serve("POST", "/sign-in/email", browser(jar{}), map[string]any{"email": "desk@example.test", "password": password})
	if _, minted := plain.body["electron_authorization_code"]; plain.Code != 200 || minted {
		t.Fatal("a plain sign-in minted a code", plain.body)
	}
}

// The exchange refuses a wrong state or verifier after spending the code,
// a malformed body, and a code whose browser session has ended.
func TestExchangeRefusals(t *testing.T) {
	f := newFixture(t, electron.Options{}, nil)
	j := jar{}
	f.signUp(j, "refuse@example.test")
	mint := func() (string, string) {
		t.Helper()
		w := f.serve("POST", "/sign-in/email?"+transferQuery("st-2"), browser(jar{}), map[string]any{"email": "refuse@example.test", "password": password})
		code, _ := w.body["electron_authorization_code"].(string)
		if code == "" {
			t.Fatal("no code was minted", w.body)
		}
		return code, sessionOf(w.Result().Header.Values("Set-Cookie"))
	}
	code, _ := mint()
	if w := f.exchange(code, "other-state", verifier); w.Code != 400 || w.code() != "STATE_MISMATCH" {
		t.Fatal("a wrong state answered", w.Code, w.body)
	}
	if w := f.exchange(code, "st-2", verifier); w.Code != 404 || w.code() != "INVALID_TOKEN" {
		t.Fatal("a code refused for its state was not spent", w.Code, w.body)
	}
	code, _ = mint()
	if w := f.exchange(code, "st-2", "another-verifier-that-is-long-enough-for-the-test-0123456"); w.Code != 400 || w.code() != "INVALID_CODE_VERIFIER" {
		t.Fatal("a wrong verifier answered", w.Code, w.body)
	}
	if w := f.exchange(code, "st-2", verifier); w.Code != 404 || w.code() != "INVALID_TOKEN" {
		t.Fatal("a code refused for its verifier was not spent", w.Code, w.body)
	}
	if w := f.serve("POST", "/electron/token", http.Header{"Origin": {app}, "Cookie": {"unrelated=1"}}, map[string]any{"token": 5, "state": ""}); w.Code != 400 || w.code() != "VALIDATION_ERROR" ||
		w.body["message"] != "[body.token] Invalid input: expected string, received number; [body.state] Too small: expected string to have >=1 characters; [body.code_verifier] Invalid input: expected string, received undefined" {
		t.Fatal("a malformed body answered", w.Code, w.body)
	}
	if w := f.exchange("unknown-code", "st-2", verifier); w.Code != 404 || w.code() != "INVALID_TOKEN" {
		t.Fatal("an unknown code answered", w.Code, w.body)
	}
	code, browserToken := mint()
	signedOut := f.serve("POST", "/sign-out", http.Header{"Origin": {base}, "Cookie": {"__Secure-authn.session_token=" + browserToken}}, map[string]any{})
	if signedOut.Code != 200 {
		t.Fatal("sign-out answered", signedOut.Code, signedOut.body)
	}
	if w := f.exchange(code, "st-2", verifier); w.Code != 404 || w.code() != "INVALID_TOKEN" || sessionOf(w.Result().Header.Values("Set-Cookie")) != "" {
		t.Fatal("a code whose browser session ended answered", w.Code, w.body)
	}
}

// A social sign-in the app starts through the proxy route keeps the app's
// request across the provider and hands the code over at the callback,
// under both state strategies.
func TestSocialSignIn(t *testing.T) {
	for _, strategy := range []auth.OAuthStateStrategy{auth.OAuthStateDatabase, auth.OAuthStateCookie} {
		t.Run(string(strategy), func(t *testing.T) {
			f := newFixture(t, electron.Options{}, func(o *auth.Options) { o.OAuthStateStrategy = strategy })
			j := jar{}
			start := f.serve("GET", "/electron/init-oauth-proxy?provider=local&callbackURL=https://trusted.test/home&"+transferQuery("st-3"), http.Header{"Sec-Fetch-Site": {"none"}}, nil)
			location, err := url.Parse(start.Header().Get("Location"))
			if start.Code != 302 || err != nil || location.Host != "provider.test" || location.Query().Get("state") == "" || start.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("the proxy start answered", start.Code, start.Header())
			}
			j.merge(start.Result().Header.Values("Set-Cookie"))
			callback := location.Query().Get("redirect_uri") + "?" + url.Values{"code": {"c"}, "state": {location.Query().Get("state")}}.Encode()
			done := f.serve("GET", callback, j.header(http.Header{}), nil)
			code, state, c := redirectToken(t, done.ResponseRecorder, "authn.electron")
			if done.Code != 302 || done.Header().Get("Location") != "https://trusted.test/home" || c == nil || state != "st-3" {
				t.Fatal("the callback answered", done.Code, done.Header())
			}
			if w := f.exchange(code, "st-3", verifier); w.Code != 200 {
				t.Fatal("the social code did not exchange", w.Code, w.body)
			}
		})
	}
}

// The proxy route refuses, with no cookie, another site's navigation, a
// missing or unknown provider, an untrusted callback URL and a bad app
// request.
func TestProxyRefusals(t *testing.T) {
	f := newFixture(t, electron.Options{}, nil)
	for _, tc := range []struct {
		name, query string
		header      http.Header
		status      int
		code        string
	}{
		{"cross-site", "provider=local&" + transferQuery("s"), http.Header{"Sec-Fetch-Site": {"cross-site"}}, 403, "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED"},
		{"no provider", transferQuery("s"), nil, 400, "VALIDATION_ERROR"},
		{"empty provider", "provider=&" + transferQuery("s"), nil, 400, "VALIDATION_ERROR"},
		{"unknown provider", "provider=absent&" + transferQuery("s"), nil, 404, "PROVIDER_NOT_FOUND"},
		{"untrusted callback", "provider=local&callbackURL=https://evil.test/&" + transferQuery("s"), nil, 403, "INVALID_CALLBACK_URL"},
		{"repeated callback", "provider=local&callbackURL=/a&callbackURL=/b&" + transferQuery("s"), nil, 400, "VALIDATION_ERROR"},
		{"other client", "provider=local&client_id=other&state=s&code_challenge=" + challenge, nil, 400, "INVALID_CLIENT_ID"},
		{"empty state", "provider=local&client_id=electron&state=&code_challenge=" + challenge, nil, 400, "MISSING_STATE"},
		{"no challenge", "provider=local&client_id=electron&state=s&code_challenge=", nil, 400, "MISSING_PKCE"},
		{"plain challenge", "provider=local&client_id=electron&state=s&code_challenge=plain", nil, 400, "VALIDATION_ERROR"},
	} {
		w := f.serve("GET", "/electron/init-oauth-proxy?"+tc.query, tc.header, nil)
		if w.Code != tc.status || w.code() != tc.code || len(w.Result().Header.Values("Set-Cookie")) != 0 {
			t.Errorf("%s answered %d %v %v", tc.name, w.Code, w.body, w.Result().Header.Values("Set-Cookie"))
		}
	}
}

// With /sign-in/social disabled, the proxy route refuses with 404 and sets
// no cookie.
func TestProxyHonorsDisabledSocialSignIn(t *testing.T) {
	f := newFixture(t, electron.Options{}, func(o *auth.Options) { o.DisabledPaths = []string{"/sign-in/social"} })
	w := f.serve("GET", "/electron/init-oauth-proxy?provider=local&"+transferQuery("s"), nil, nil)
	if w.Code != 404 || len(w.Result().Header.Values("Set-Cookie")) != 0 {
		t.Fatal("a disabled social sign-in started through the proxy", w.Code, w.Header())
	}
}

// A signed-in browser hands its user to the app with a fresh code; the
// app's request is validated, and a signed-out request is refused.
func TestTransferUser(t *testing.T) {
	f := newFixture(t, electron.Options{}, nil)
	j := jar{}
	f.signUp(j, "transfer@example.test")
	w := f.serve("POST", "/electron/transfer-user?"+transferQuery("st-4"), browser(j), map[string]any{"callbackURL": "/back"})
	code, _ := w.body["electron_authorization_code"].(string)
	if w.Code != 200 || w.body["url"] != "/back" || w.body["redirect"] != true || code == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("transfer-user answered", w.Code, w.body, w.Header())
	}
	if got := f.exchange(code, "st-4", verifier); got.Code != 200 {
		t.Fatal("the transferred code did not exchange", got.Code, got.body)
	}
	if w := f.serve("POST", "/electron/transfer-user?"+transferQuery("st-4"), browser(jar{}), map[string]any{}); w.Code != 401 {
		t.Fatal("a signed-out transfer answered", w.Code, w.body)
	}
	// A guest is never handed to the app.
	guest := jar{}
	guest.merge(f.serve("POST", "/sign-in/anonymous", browser(guest), map[string]any{}).Result().Header.Values("Set-Cookie"))
	if w := f.serve("POST", "/electron/transfer-user?"+transferQuery("st-4"), browser(guest), map[string]any{}); w.Code != 403 || w.code() != "ANONYMOUS_USER" {
		t.Fatal("a guest's transfer answered", w.Code, w.body)
	}
	if w := f.serve("POST", "/electron/transfer-user?client_id=electron&code_challenge="+challenge, browser(j), map[string]any{}); w.Code != 400 || w.code() != "VALIDATION_ERROR" ||
		w.body["message"] != "[query.state] Invalid input: expected string, received undefined" {
		t.Fatal("a transfer without a state answered", w.Code, w.body)
	}
	if w := f.serve("POST", "/electron/transfer-user?client_id=electron&state=&code_challenge="+challenge, browser(j), map[string]any{}); w.Code != 400 || w.code() != "MISSING_STATE" {
		t.Fatal("a transfer with an empty state answered", w.Code, w.body)
	}
	if w := f.serve("POST", "/electron/transfer-user?"+transferQuery("st-4"), browser(j), map[string]any{"callbackURL": false}); w.Code != 400 {
		t.Fatal("a non-string callbackURL answered", w.Code, w.body)
	}
}

// A sign-in that finishes on a later route, a magic link here, carries the
// app's request in the transfer cookie and hands the code over there.
func TestTransferCookieCompletesLaterSignIn(t *testing.T) {
	f := newFixture(t, electron.Options{}, nil)
	j := jar{}
	sent := f.serve("POST", "/sign-in/magic-link?"+transferQuery("st-5"), browser(j), map[string]any{"email": "link@example.test"})
	if sent.Code != 200 || len(f.links) != 1 {
		t.Fatal("the magic link was not sent", sent.Code, sent.body)
	}
	j.merge(sent.Result().Header.Values("Set-Cookie"))
	if _, ok := j["__Secure-authn.transfer_token"]; !ok {
		t.Fatal("the start kept no transfer cookie", j)
	}
	verify := f.serve("GET", f.links[0], j.header(http.Header{}), nil)
	code, state, c := redirectToken(t, verify.ResponseRecorder, "authn.electron")
	if verify.Code != 302 || c == nil || state != "st-5" {
		t.Fatal("the link answered", verify.Code, verify.Header())
	}
	j.merge(verify.Result().Header.Values("Set-Cookie"))
	if _, kept := j["__Secure-authn.transfer_token"]; kept {
		t.Fatal("the transfer cookie outlived the sign-in")
	}
	if w := f.exchange(code, "st-5", verifier); w.Code != 200 {
		t.Fatal("the magic link code did not exchange", w.Code, w.body)
	}
}

// A pending transfer cookie is spent only by the sign-in it began: a
// direct sign-in without the app's request mints nothing and clears it.
func TestPendingTransferStaysWithItsSignIn(t *testing.T) {
	f := newFixture(t, electron.Options{}, nil)
	j := jar{}
	f.signUp(j, "pending@example.test")
	planted := jar{}
	planted.merge(f.serve("POST", "/sign-in/magic-link?"+transferQuery("st-6"), browser(planted), map[string]any{"email": "pending@example.test"}).Result().Header.Values("Set-Cookie"))
	w := f.serve("POST", "/sign-in/email", browser(planted), map[string]any{"email": "pending@example.test", "password": password})
	if _, minted := w.body["electron_authorization_code"]; w.Code != 200 || minted {
		t.Fatal("a sign-in without the app's request spent the pending transfer", w.body)
	}
	planted.merge(w.Result().Header.Values("Set-Cookie"))
	if _, kept := planted["__Secure-authn.transfer_token"]; kept {
		t.Fatal("the pending transfer survived another sign-in")
	}
	// A pending transfer for one email is not spent by another account's
	// magic link finished in the same browser.
	shared := jar{}
	f.signUp(jar{}, "other@example.test")
	shared.merge(f.serve("POST", "/sign-in/magic-link?"+transferQuery("st-8"), browser(shared), map[string]any{"email": "pending@example.test"}).Result().Header.Values("Set-Cookie"))
	f.links = nil
	f.serve("POST", "/sign-in/magic-link", browser(jar{}), map[string]any{"email": "other@example.test"})
	other := f.serve("GET", f.links[0], shared.header(http.Header{}), nil)
	if other.Code != 302 || sessionOf(other.Result().Header.Values("Set-Cookie")) == "" {
		t.Fatal("the other account's magic link did not sign in", other.Code, other.Header())
	}
	if code, _, _ := redirectToken(t, other.ResponseRecorder, "authn.electron"); code != "" {
		t.Fatal("another account's sign-in spent the pending transfer")
	}
	// A start without the app's request also clears a pending transfer.
	again := jar{}
	again.merge(f.serve("POST", "/sign-in/magic-link?"+transferQuery("st-6"), browser(again), map[string]any{"email": "pending@example.test"}).Result().Header.Values("Set-Cookie"))
	again.merge(f.serve("POST", "/sign-in/magic-link", browser(again), map[string]any{"email": "pending@example.test"}).Result().Header.Values("Set-Cookie"))
	if _, kept := again["__Secure-authn.transfer_token"]; kept {
		t.Fatal("a start without the app's request kept the pending transfer")
	}
}

// A username or phone number start is bound to the account it names: its
// own second factor mints the code, while another account's second factor
// finished in the same browser mints nothing, and a start that names no
// account keeps nothing.
func TestAccountBoundStarts(t *testing.T) {
	var sms string
	f := newFixture(t, electron.Options{}, func(o *auth.Options) {
		names, err := username.New(username.Options{})
		if err != nil {
			t.Fatal(err)
		}
		phones, err := phonenumber.New(phonenumber.Options{SendOTP: func(_ context.Context, m phonenumber.Message) error { sms = m.Code; return nil }})
		if err != nil {
			t.Fatal(err)
		}
		o.Plugins = append([]auth.Plugin{names, phones, twofactor.New(twofactor.Options{SkipVerificationOnEnable: true})}, o.Plugins...)
	})
	// account signs up with a username and a verified phone number, and
	// turns on a second factor; it answers with the backup codes.
	account := func(email, name, phone string) []string {
		t.Helper()
		j := jar{}
		up := f.serve("POST", "/sign-up/email", browser(j), map[string]any{"name": "User", "email": email, "password": password, "username": name})
		if up.Code != 200 {
			t.Fatal("sign-up answered", up.Code, up.body)
		}
		j.merge(up.Result().Header.Values("Set-Cookie"))
		if w := f.serve("POST", "/phone-number/send-otp", browser(j), map[string]any{"phoneNumber": phone}); w.Code != 200 {
			t.Fatal("send-otp answered", w.Code, w.body)
		}
		if w := f.serve("POST", "/phone-number/verify", browser(j), map[string]any{"phoneNumber": phone, "code": sms, "updatePhoneNumber": true}); w.Code != 200 {
			t.Fatal("verify answered", w.Code, w.body)
		}
		enabled := f.serve("POST", "/two-factor/enable", browser(j), map[string]any{"password": password})
		var codes []string
		list, _ := enabled.body["backupCodes"].([]any)
		for _, c := range list {
			codes = append(codes, c.(string))
		}
		if enabled.Code != 200 || len(codes) < 2 {
			t.Fatal("enable answered", enabled.Code, enabled.body)
		}
		return codes
	}
	desk, other := account("desk@example.test", "desk_user", "+12025550131"), account("other@example.test", "other_user", "+12025550132")
	starts := []struct{ path, field, value string }{
		{"/sign-in/username", "username", "Desk_User"},
		{"/sign-in/phone-number", "phoneNumber", "+12025550131"},
	}
	for i, start := range starts {
		// The start finished by its own second factor mints the code.
		j := jar{}
		state := "st-bound-" + start.field
		w := f.serve("POST", start.path+"?"+transferQuery(state), browser(j), map[string]any{start.field: start.value, "password": password})
		if w.Code != 200 || w.body["twoFactorRedirect"] != true {
			t.Fatal(start.path, "answered", w.Code, w.body)
		}
		j.merge(w.Result().Header.Values("Set-Cookie"))
		done := f.serve("POST", "/two-factor/verify-backup-code", browser(j), map[string]any{"code": desk[i]})
		code, got, _ := redirectToken(t, done.ResponseRecorder, "authn.electron")
		if done.Code != 200 || code == "" || got != state {
			t.Fatal("the second factor after", start.path, "minted no code", done.Code, done.body)
		}
		if w := f.exchange(code, state, verifier); w.Code != 200 || w.body["user"].(map[string]any)["email"] != "desk@example.test" {
			t.Fatal("the code did not exchange for its account", w.Code, w.body)
		}

		// Another account's second factor, begun before the app's start in
		// the same browser, does not spend the app's request.
		shared := jar{}
		challenged := f.serve("POST", "/sign-in/email", browser(shared), map[string]any{"email": "other@example.test", "password": password})
		if challenged.body["twoFactorRedirect"] != true {
			t.Fatal("the other account was not challenged", challenged.Code, challenged.body)
		}
		shared.merge(challenged.Result().Header.Values("Set-Cookie"))
		refused := f.serve("POST", start.path+"?"+transferQuery("st-shared"), browser(shared), map[string]any{start.field: start.value, "password": "a wrong password here"})
		if refused.Code != 401 {
			t.Fatal(start.path, "with a wrong password answered", refused.Code, refused.body)
		}
		shared.merge(refused.Result().Header.Values("Set-Cookie"))
		if _, kept := shared["__Secure-authn.transfer_token"]; !kept {
			t.Fatal("the refused start kept no transfer")
		}
		done = f.serve("POST", "/two-factor/verify-backup-code", browser(shared), map[string]any{"code": other[i]})
		if done.Code != 200 || sessionOf(done.Result().Header.Values("Set-Cookie")) == "" {
			t.Fatal("the other account's second factor answered", done.Code, done.body)
		}
		if code, _, _ := redirectToken(t, done.ResponseRecorder, "authn.electron"); code != "" {
			t.Fatal("another account's second factor spent the request of", start.path)
		}
	}

	// A start that names no account keeps nothing and clears a pending one.
	j := jar{}
	j.merge(f.serve("POST", "/sign-in/magic-link?"+transferQuery("st-none"), browser(j), map[string]any{"email": "desk@example.test"}).Result().Header.Values("Set-Cookie"))
	j.merge(f.serve("POST", "/sign-in/email?"+transferQuery("st-none"), browser(j), map[string]any{"password": password}).Result().Header.Values("Set-Cookie"))
	if _, kept := j["__Secure-authn.transfer_token"]; kept {
		t.Fatal("a start that names no account kept the app's request")
	}
	// A transfer cookie that names no account, as an earlier version kept,
	// is spent by no sign-in.
	legacy := f.auth.SignedCookie("transfer_token", base64.RawURLEncoding.EncodeToString([]byte(`{"state":"st-legacy","code_challenge":"`+challenge+`"}`)), 300)
	f.links = nil
	f.serve("POST", "/sign-in/magic-link", browser(jar{}), map[string]any{"email": "legacy@example.test"})
	w := f.serve("GET", f.links[0], jar{legacy.Name: legacy.Value}.header(http.Header{}), nil)
	if w.Code != 302 || sessionOf(w.Result().Header.Values("Set-Cookie")) == "" {
		t.Fatal("the magic link did not sign in", w.Code, w.Header())
	}
	if code, _, _ := redirectToken(t, w.ResponseRecorder, "authn.electron"); code != "" {
		t.Fatal("a transfer that names no account was spent")
	}
}

// New applies the defaults and refuses names and durations it cannot use;
// a custom client ID and prefix name the redirect cookie.
func TestOptions(t *testing.T) {
	for name, o := range map[string]electron.Options{
		"bad cookie name":    {CookiePrefix: "bad name"},
		"secure prefix":      {CookiePrefix: "__Secure-x"},
		"host prefix":        {CookiePrefix: "__HOST-x"},
		"short code life":    {CodeExpiresIn: 500 * time.Millisecond},
		"short cookie life":  {RedirectCookieExpiresIn: 500 * time.Millisecond},
		"negative code life": {CodeExpiresIn: -1},
	} {
		if _, err := electron.New(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	f := newFixture(t, electron.Options{ClientID: "desk", CookiePrefix: "app", RedirectCookieExpiresIn: 30 * time.Second, CodeExpiresIn: 90 * time.Second}, nil)
	j := jar{}
	f.signUp(j, "options@example.test")
	query := url.Values{"client_id": {"desk"}, "state": {"st-7"}, "code_challenge": {challenge}}.Encode()
	w := f.serve("POST", "/electron/transfer-user?"+query, browser(j), map[string]any{})
	code, _, c := redirectToken(t, w.ResponseRecorder, "app.desk")
	if w.Code != 200 || c == nil || c.MaxAge != 30 {
		t.Fatal("the custom redirect cookie is", c, w.body)
	}
	// CodeExpiresIn sets the code's lifetime and the transfer cookie's.
	if _, _, expires, err := f.store.FindElectronCode(t.Context(), code, time.Now()); err != nil || time.Until(expires) < 85*time.Second || time.Until(expires) > 91*time.Second {
		t.Fatal("the code lives until", expires, err)
	}
	start := f.serve("POST", "/sign-in/magic-link?"+query, browser(jar{}), map[string]any{"email": "options@example.test"})
	transferAge := -2
	for _, line := range start.Result().Header.Values("Set-Cookie") {
		if ck, err := http.ParseSetCookie(line); err == nil && strings.HasSuffix(ck.Name, ".transfer_token") {
			transferAge = ck.MaxAge
		}
	}
	if transferAge != 90 {
		t.Fatal("the transfer cookie lives", transferAge)
	}
	if w := f.serve("POST", "/electron/transfer-user?"+transferQuery("st-7"), browser(j), map[string]any{}); w.Code != 400 || w.code() != "INVALID_CLIENT_ID" {
		t.Fatal("the default client ID was accepted", w.Code, w.body)
	}
}
