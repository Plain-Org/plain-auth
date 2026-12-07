package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	"golang.org/x/oauth2"
)

// fakeProvider answers each URL with a fixed status and JSON body and counts
// the requests it serves.
type fakeProvider struct {
	t       *testing.T
	answers map[string]func(*http.Request) (int, string)
	calls   map[string]int
}

func newFake(t *testing.T, answers map[string]func(*http.Request) (int, string)) *fakeProvider {
	return &fakeProvider{t: t, answers: answers, calls: map[string]int{}}
}

func fixed(status int, body string) func(*http.Request) (int, string) {
	return func(*http.Request) (int, string) { return status, body }
}

func (f *fakeProvider) client() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		key := r.URL.String()
		answer, ok := f.answers[key]
		if !ok {
			key, _, _ = strings.Cut(key, "?")
			answer, ok = f.answers[key]
		}
		if !ok {
			f.t.Fatalf("unexpected request %s", r.URL)
		}
		f.calls[key]++
		status, body := answer(r)
		return textResponse(status, "application/json", body), nil
	})}
}

// flowWith runs a browser sign-in like runBrowserFlow, adding extra fields
// to the callback query.
func flowWith(t *testing.T, name string, p auth.OAuthProvider, extra url.Values) browserFlow {
	t.Helper()
	f := runBrowserFlow(t, name, p)
	if extra == nil {
		return f
	}
	start := httptest.NewRequest("POST", "https://app.example.org/api/auth/sign-in/social", strings.NewReader(`{"provider":"`+name+`","callbackURL":"/done","errorCallbackURL":"/oops"}`))
	start.Header.Set("Content-Type", "application/json")
	start.Header.Set("Origin", "https://app.example.org")
	res := httptest.NewRecorder()
	f.h.ServeHTTP(res, start)
	u, err := url.Parse(res.Header().Get("Location"))
	if err != nil || res.Code != 200 {
		t.Fatalf("start: %d %v", res.Code, err)
	}
	q := url.Values{"code": {"provider-code"}, "state": {u.Query().Get("state")}}
	for k, v := range extra {
		q[k] = v
	}
	callback := httptest.NewRequest("GET", "https://app.example.org/api/auth/callback/"+name+"?"+q.Encode(), nil)
	for _, c := range res.Result().Cookies() {
		callback.AddCookie(c)
	}
	done := httptest.NewRecorder()
	f.h.ServeHTTP(done, callback)
	return browserFlow{h: f.h, callback: done, authorize: u, mount: f.mount}
}

// refused requires the callback to land on the error callback with code and
// to set no session.
func refused(t *testing.T, f browserFlow, code, label string) {
	t.Helper()
	if location := f.callback.Header().Get("Location"); location != "/oops?error="+code {
		t.Errorf("%s: the callback went to %q, want error=%s", label, location, code)
	}
	for _, c := range f.callback.Result().Cookies() {
		if strings.HasSuffix(c.Name, "session_token") && c.MaxAge >= 0 && c.Value != "" {
			t.Errorf("%s: a refused sign-in set a session cookie", label)
		}
	}
}

func signedInUser(t *testing.T, f browserFlow) auth.User {
	t.Helper()
	if location := f.callback.Header().Get("Location"); location != "/done" {
		t.Fatalf("the callback went to %q", location)
	}
	var session auth.SessionResult
	f.call(t, "GET", "/get-session", "", &session)
	return session.User
}

func preset(t *testing.T, name, secret string, fake *fakeProvider) auth.OAuthProvider {
	t.Helper()
	p, err := New(name, "client", secret)
	if err != nil {
		t.Fatal(err)
	}
	p.HTTPClient = fake.client()
	return p
}

// Cloudflare names a user without first and last names by email, refuses a
// profile answer that is not a success, and lets a wrapped profile map add
// fields, as another runtime's mapProfileToUser does.
func TestCloudflareProfileCases(t *testing.T) {
	const token, profile = "https://dash.cloudflare.com/oauth2/token", "https://api.cloudflare.com/client/v4/user"
	tokens := fixed(200, `{"access_token":"a","token_type":"bearer"}`)
	user := signedInUser(t, runBrowserFlow(t, "cloudflare", preset(t, "cloudflare", "secret", newFake(t, map[string]func(*http.Request) (int, string){
		token: tokens, profile: fixed(200, `{"success":true,"result":{"id":"cf-sub","email":"person@example.org"}}`)}))))
	if user.Name != "person@example.org" || user.Image != nil {
		t.Fatalf("a profile without names signed in as %+v", user)
	}
	for label, answer := range map[string]func(*http.Request) (int, string){
		"an unsuccessful answer": fixed(200, `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}`),
		"an error status":        fixed(500, `{"success":false}`),
	} {
		refused(t, runBrowserFlow(t, "cloudflare", preset(t, "cloudflare", "secret", newFake(t, map[string]func(*http.Request) (int, string){token: tokens, profile: answer}))), "unable_to_get_user_info", label)
	}
	p := preset(t, "cloudflare", "secret", newFake(t, map[string]func(*http.Request) (int, string){
		token: tokens, profile: fixed(200, `{"success":true,"result":{"id":"cf-sub","email":"person@example.org","first_name":"A","last_name":"Person"}}`)}))
	resolve := p.Resolve
	p.Resolve = func(ctx context.Context, t *oauth2.Token, nonce string) (auth.OAuthProfile, error) {
		profile, err := resolve(ctx, t, nonce)
		profile.EmailVerified = true
		return profile, err
	}
	if user := signedInUser(t, runBrowserFlow(t, "cloudflare", p)); !user.EmailVerified || user.Name != "A Person" {
		t.Fatalf("a wrapped profile map was not applied: %+v", user)
	}
}

// Discord derives a default avatar from the snowflake or the legacy
// discriminator, refuses a non-numeric snowflake, falls back to the
// username, and an account without an email is refused unless a wrapped
// profile map supplies one.
func TestDiscordProfileCases(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile profileData
		image   string
		display string
		fails   bool
	}{
		{"default avatar", profileData{"id": "80351110224678912", "username": "person", "global_name": "A Person", "avatar": nil, "discriminator": "0"}, "https://cdn.discordapp.com/embed/avatars/5.png", "A Person", false},
		{"legacy discriminator", profileData{"id": "80351110224678912", "username": "person", "discriminator": "1234"}, "https://cdn.discordapp.com/embed/avatars/4.png", "person", false},
		{"static avatar", profileData{"id": "42", "username": "person", "global_name": "", "avatar": "abc", "discriminator": "0"}, "https://cdn.discordapp.com/avatars/42/abc.png", "person", false},
		{"animated avatar", profileData{"id": "42", "username": "person", "avatar": "a_abc", "discriminator": "0"}, "https://cdn.discordapp.com/avatars/42/a_abc.gif", "person", false},
		{"non-numeric snowflake", profileData{"id": "not-a-number", "username": "person", "discriminator": "0"}, "", "", true},
	} {
		got, err := mapProfile("discord", tc.profile)
		if tc.fails {
			if err == nil {
				t.Errorf("%s: mapped %+v", tc.name, got)
			}
			continue
		}
		if err != nil || got.Image == nil || *got.Image != tc.image || got.Name != tc.display {
			t.Errorf("%s: got %+v %v", tc.name, got, err)
		}
	}
	const token, profile = "https://discord.com/api/oauth2/token", "https://discord.com/api/users/%40me"
	phoneOnly := func() map[string]func(*http.Request) (int, string) {
		return map[string]func(*http.Request) (int, string){token: fixed(200, `{"access_token":"a","token_type":"bearer"}`),
			profile: fixed(200, `{"id":"42","username":"phone","email":null,"verified":false,"discriminator":"0","avatar":"abc"}`)}
	}
	refused(t, runBrowserFlow(t, "discord", preset(t, "discord", "secret", newFake(t, phoneOnly()))), "email_not_found", "a phone-only Discord account")
	p := preset(t, "discord", "secret", newFake(t, phoneOnly()))
	resolve := p.Resolve
	p.Resolve = func(ctx context.Context, t *oauth2.Token, nonce string) (auth.OAuthProfile, error) {
		profile, err := resolve(ctx, t, nonce)
		if profile.Email == "" {
			profile.Email = profile.Subject + "@discord.users.example.org"
		}
		return profile, err
	}
	if user := signedInUser(t, runBrowserFlow(t, "discord", p)); user.Email != "42@discord.users.example.org" || user.EmailVerified {
		t.Fatalf("a fallback email did not sign in: %+v", user)
	}
}

// GitLab refuses a blocked or locked account and names a user without a
// name by username.
func TestGitLabProfileCases(t *testing.T) {
	const token, profile = "https://gitlab.com/oauth/token", "https://gitlab.com/api/v4/user"
	run := func(body string) browserFlow {
		return runBrowserFlow(t, "gitlab", preset(t, "gitlab", "secret", newFake(t, map[string]func(*http.Request) (int, string){
			token: fixed(200, `{"access_token":"a","token_type":"bearer"}`), profile: fixed(200, body)})))
	}
	refused(t, run(`{"id":1,"username":"blocked","email":"b@example.org","state":"blocked","locked":false}`), "unable_to_get_user_info", "a blocked GitLab account")
	refused(t, run(`{"id":2,"username":"locked","email":"l@example.org","state":"active","locked":true}`), "unable_to_get_user_info", "a locked GitLab account")
	if user := signedInUser(t, run(`{"id":3,"username":"handle","email":"h@example.org","state":"active","locked":false}`)); user.Name != "handle" {
		t.Fatalf("a GitLab account without a name signed in as %+v", user)
	}
}

// VK needs exactly one device_id on the callback before the code is
// exchanged, and a profile without an email is refused.
func TestVKCallbackCases(t *testing.T) {
	const token, profile = "https://id.vk.com/oauth2/auth", "https://id.vk.com/oauth2/user_info"
	answers := func(user string) *fakeProvider {
		return newFake(t, map[string]func(*http.Request) (int, string){token: fixed(200, `{"access_token":"a","token_type":"bearer"}`), profile: fixed(200, user)})
	}
	for label, extra := range map[string]url.Values{"no device_id": nil, "two device_ids": {"device_id": {"one", "two"}}} {
		fake := answers(`{"user":{"user_id":"vk-1","email":"p@example.org"}}`)
		var f browserFlow
		if extra == nil {
			f = runBrowserFlow(t, "vk", preset(t, "vk", "secret", fake))
		} else {
			f = flowWith(t, "vk", preset(t, "vk", "secret", fake), extra)
		}
		refused(t, f, "invalid_code", "a VK callback with "+label)
		if fake.calls[token] != 0 {
			t.Errorf("a VK callback with %s exchanged its code", label)
		}
	}
	refused(t, flowWith(t, "vk", preset(t, "vk", "secret", answers(`{"user":{"user_id":"vk-1","first_name":"No","last_name":"Email"}}`)), url.Values{"device_id": {"device"}}), "email_not_found", "a VK profile without an email")
}

// PayPal needs a secret for its Basic client authentication, and a
// back-channel ID token that is not a JWT refuses the sign-in.
func TestPayPalCases(t *testing.T) {
	p, err := New("paypal", "client", "")
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := auth.New(auth.Options{Store: store, BaseURL: "https://app.example.org", Secret: strings.Repeat("s", 32), SocialProviders: map[string]auth.OAuthProvider{"paypal": p}}); err == nil || !strings.Contains(err.Error(), "client secret") {
		t.Fatal("PayPal without a client secret started or failed for another reason:", err)
	}
	const token, profile = "https://api-m.sandbox.paypal.com/v1/oauth2/token", "https://api-m.sandbox.paypal.com/v1/identity/oauth2/userinfo?schema=paypalv1.1"
	refused(t, runBrowserFlow(t, "paypal", preset(t, "paypal", "secret", newFake(t, map[string]func(*http.Request) (int, string){
		token:   fixed(200, `{"access_token":"a","token_type":"bearer","id_token":"not-a-jwt"}`),
		profile: fixed(200, `{"user_id":"paypal-id","email":"p@example.org","email_verified":true}`)}))), "unable_to_get_user_info", "a PayPal ID token that is not a JWT")
}

// WeChat keys an account without a union ID to its open ID with a
// placeholder email, and refuses exchange errors, a userinfo error or an
// answer for another open ID, and a token without an open ID.
func TestWeChatCases(t *testing.T) {
	const token, profile = "https://api.weixin.qq.com/sns/oauth2/access_token", "https://api.weixin.qq.com/sns/userinfo"
	run := func(tokens, user string) browserFlow {
		return runBrowserFlow(t, "wechat", preset(t, "wechat", "secret", newFake(t, map[string]func(*http.Request) (int, string){token: fixed(200, tokens), profile: fixed(200, user)})))
	}
	good := `{"access_token":"a","openid":"open-1","scope":"snsapi_login"}`
	if user := signedInUser(t, run(good, `{"openid":"open-1","nickname":"Open"}`)); user.Email != "open-1@wechat.placeholder.invalid" {
		t.Fatalf("an account without a union ID signed in as %+v", user)
	}
	refused(t, run(`{"errcode":40029,"errmsg":"invalid code"}`, `{}`), "invalid_code", "a WeChat exchange error")
	refused(t, run(good, `{"errcode":40003,"errmsg":"invalid openid"}`), "unable_to_get_user_info", "a WeChat userinfo error")
	refused(t, run(good, `{"openid":"open-2","unionid":"u-2","nickname":"Other"}`), "unable_to_get_user_info", "a WeChat profile for another open ID")
	refused(t, run(`{"access_token":"a","scope":"snsapi_login"}`, `{"openid":"open-1"}`), "unable_to_get_user_info", "a WeChat token without an open ID")
}

// GitHub refreshes an expiring token with the refresh grant and its client
// credentials in the form, refuses a successful status that carries an
// OAuth error, and keeps a public email that the email list verifies.
func TestGitHubTokenCases(t *testing.T) {
	const token, user, emails = "https://github.com/login/oauth/access_token", "https://api.github.com/user", "https://api.github.com/user/emails"
	refreshes := 0
	fake := newFake(t, map[string]func(*http.Request) (int, string){
		token: func(r *http.Request) (int, string) {
			_ = r.ParseForm()
			if r.Form.Get("grant_type") == "refresh_token" {
				refreshes++
				if r.Form.Get("refresh_token") != "ghr_1" || r.Form.Get("client_id") != "client" || r.Form.Get("client_secret") != "secret" {
					t.Error("the GitHub refresh grant sent", r.Form)
				}
				return 200, `{"access_token":"gho_2","refresh_token":"ghr_2","expires_in":28800,"token_type":"bearer"}`
			}
			return 200, `{"access_token":"gho_1","refresh_token":"ghr_1","expires_in":28800,"token_type":"bearer"}`
		},
		user:   fixed(200, `{"id":9,"login":"octo","email":"octo@example.org"}`),
		emails: fixed(200, `[{"email":"octo@example.org","primary":true,"verified":true}]`),
	})
	p := GitHub("client", "secret")
	p.HTTPClient = fake.client()
	f := runBrowserFlow(t, "github", p)
	if u := signedInUser(t, f); u.Email != "octo@example.org" || !u.EmailVerified {
		t.Fatalf("a verified public email signed in as %+v", u)
	}
	var accounts []struct{ ID string }
	f.call(t, "GET", "/list-accounts", "", &accounts)
	var refreshed struct{ AccessToken string }
	if len(accounts) != 1 || f.call(t, "POST", "/refresh-token", `{"accountId":"`+accounts[0].ID+`"}`, &refreshed) != 200 || refreshed.AccessToken != "gho_2" || refreshes != 1 {
		t.Fatalf("the GitHub refresh gave %+v after %d grants", refreshed, refreshes)
	}
	failing := GitHub("client", "secret")
	failing.HTTPClient = newFake(t, map[string]func(*http.Request) (int, string){token: fixed(200, `{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired."}`)}).client()
	refused(t, runBrowserFlow(t, "github", failing), "invalid_code", "a GitHub error in a successful status")
}

// A PayPal preset's Resolve can be wrapped to map the profile, as
// mapProfileToUser does, or replaced to read another endpoint, as
// getUserInfo does; PayPal has no direct ID-token sign-in unless a
// VerifyIDToken is supplied.
func TestPayPalPresetData(t *testing.T) {
	const token, profile = "https://api-m.sandbox.paypal.com/v1/oauth2/token", "https://api-m.sandbox.paypal.com/v1/identity/oauth2/userinfo?schema=paypalv1.1"
	fake := func(extra map[string]func(*http.Request) (int, string)) *fakeProvider {
		routes := map[string]func(*http.Request) (int, string){
			token:   fixed(200, `{"access_token":"a","token_type":"bearer","expires_in":3600}`),
			profile: fixed(200, `{"user_id":"pp-1","email":"p@example.org","email_verified":true,"name":"P","given_name":"Pat","family_name":"Payer"}`),
		}
		for k, v := range extra {
			routes[k] = v
		}
		return newFake(t, routes)
	}
	mapped := preset(t, "paypal", "secret", fake(nil))
	resolve := mapped.Resolve
	mapped.Resolve = func(ctx context.Context, tok *oauth2.Token, nonce string) (auth.OAuthProfile, error) {
		p, err := resolve(ctx, tok, nonce)
		var names struct {
			Given  string `json:"given_name"`
			Family string `json:"family_name"`
		}
		if raw, _ := json.Marshal(p.Data); err == nil && json.Unmarshal(raw, &names) == nil {
			p.Name = fmt.Sprint(names.Given, " ", names.Family)
		}
		return p, err
	}
	if user := signedInUser(t, runBrowserFlow(t, "paypal", mapped)); user.Name != "Pat Payer" || user.Email != "p@example.org" {
		t.Fatalf("a wrapped PayPal Resolve signed in as %+v", user)
	}
	const custom = "https://profile.example.org/paypal"
	replaced := preset(t, "paypal", "secret", fake(map[string]func(*http.Request) (int, string){
		custom: func(r *http.Request) (int, string) {
			if r.Header.Get("Authorization") != "Bearer a" {
				return 401, `{}`
			}
			return 200, `{"id":"custom-1","mail":"custom@example.org"}`
		},
	}))
	replaced.Resolve = func(ctx context.Context, tok *oauth2.Token, _ string) (auth.OAuthProfile, error) {
		req, _ := http.NewRequestWithContext(ctx, "GET", custom, nil)
		tok.SetAuthHeader(req)
		res, err := ctx.Value(oauth2.HTTPClient).(*http.Client).Do(req)
		if err != nil {
			return auth.OAuthProfile{}, err
		}
		defer res.Body.Close()
		var out struct{ ID, Mail string }
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out.ID == "" {
			return auth.OAuthProfile{}, errors.New("no profile")
		}
		return auth.OAuthProfile{Subject: out.ID, Email: out.Mail, EmailVerified: true, Name: "Custom"}, nil
	}
	if user := signedInUser(t, runBrowserFlow(t, "paypal", replaced)); user.Email != "custom@example.org" {
		t.Fatalf("a replaced PayPal Resolve signed in as %+v", user)
	}
	direct := func(p auth.OAuthProvider) *httptest.ResponseRecorder {
		return newGenericHost(t, "paypal", p).post("/sign-in/social", `{"provider":"paypal","idToken":{"token":"t.o.k","nonce":"n"}}`, nil)
	}
	if res := direct(preset(t, "paypal", "secret", fake(nil))); res.Code != 404 || !strings.Contains(res.Body.String(), "ID_TOKEN_NOT_SUPPORTED") {
		t.Fatal("PayPal without a verifier answered an ID token with", res.Code, res.Body)
	}
	verified := preset(t, "paypal", "secret", fake(nil))
	verified.VerifyIDToken = func(_ context.Context, raw, nonce string) (auth.OAuthProfile, time.Time, error) {
		if raw != "t.o.k" || nonce != "n" {
			return auth.OAuthProfile{}, time.Time{}, errors.New("not ours")
		}
		return auth.OAuthProfile{Subject: "pp-direct", Email: "direct@example.org", EmailVerified: true, Name: "Direct"}, time.Now().Add(time.Hour), nil
	}
	if res := direct(verified); res.Code != 200 {
		t.Fatal("PayPal with a verifier answered", res.Code, res.Body)
	}
}

// An address PayPal returns, when the app is allowed to read it, stays in
// the account's raw profile, so the reference's unused
// requestShippingAddress needs no Go option.
func TestPayPalAddressInProfile(t *testing.T) {
	const token, profile = "https://api-m.sandbox.paypal.com/v1/oauth2/token", "https://api-m.sandbox.paypal.com/v1/identity/oauth2/userinfo?schema=paypalv1.1"
	f := runBrowserFlow(t, "paypal", preset(t, "paypal", "secret", newFake(t, map[string]func(*http.Request) (int, string){
		token:   fixed(200, `{"access_token":"a","token_type":"bearer","expires_in":3600}`),
		profile: fixed(200, `{"user_id":"pp-1","email":"p@example.org","email_verified":true,"name":"P","address":{"street_address":"1 Main St","locality":"Town","country":"US"}}`),
	})))
	signedInUser(t, f)
	var accounts []struct{ ID string }
	f.call(t, "GET", "/list-accounts", "", &accounts)
	var info struct{ Data map[string]any }
	if len(accounts) != 1 || f.call(t, "GET", "/account-info?accountId="+accounts[0].ID, "", &info) != 200 {
		t.Fatal("account-info failed")
	}
	if address, _ := info.Data["address"].(map[string]any); address["locality"] != "Town" {
		t.Fatalf("the PayPal address is not in the profile: %+v", info.Data)
	}
}
