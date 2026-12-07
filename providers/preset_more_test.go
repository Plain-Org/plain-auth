package providers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

// Auth0, Keycloak and Okta default to HTTP Basic at the token endpoint and
// send the client credentials in the form when TokenEndpointAuth asks.
func TestEnterprisePresetsClientSecretPost(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("testdata/enterprise_oidc.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Name, Preset, Input, Issuer string }
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	presets := map[string]func(context.Context, string, string, string) (auth.OAuthProvider, error){"auth0": Auth0, "keycloak": Keycloak, "okta": Okta}
	for _, tc := range cases {
		name, preset, issuer := tc.Name, presets[tc.Preset], tc.Issuer
		t.Run(name, func(t *testing.T) {
			base := strings.TrimRight(issuer, "/")
			var nonce string
			exchanges := 0
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var response any
				switch r.URL.String() {
				case base + "/.well-known/openid-configuration":
					response = map[string]any{"issuer": issuer, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
				case base + "/token":
					exchanges++
					_, _, basic := r.BasicAuth()
					if err := r.ParseForm(); err != nil || basic || r.PostForm.Get("client_id") != "client" || r.PostForm.Get("client_secret") != "secret" {
						t.Fatal("client_secret_post did not send the credentials in the form:", basic, r.PostForm)
					}
					response = map[string]any{"access_token": "fixture", "token_type": "Bearer", "id_token": signedClaims(t, key, issuer, "subject", nonce, map[string]any{"email": "owner@example.test", "email_verified": true})}
				case base + "/keys":
					response = map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}}
				default:
					t.Fatalf("unexpected provider request %s", r.URL)
				}
				data, _ := json.Marshal(response)
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
			})
			ctx := context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Transport: transport})
			provider, err := preset(ctx, tc.Input, "client", "secret")
			if err != nil {
				t.Fatal(err)
			}
			provider.TokenEndpointAuth = auth.TokenEndpointAuth{Method: auth.TokenAuthClientSecretPost}
			provider.HTTPClient = &http.Client{Transport: transport}
			f := runBrowserFlowNonce(t, name, provider, &nonce)
			if f.callback.Code != 302 || f.callback.Header().Get("Location") != "/done" || exchanges != 1 {
				t.Fatalf("the %s sign-in with client_secret_post landed at %q", name, f.callback.Header().Get("Location"))
			}
		})
	}
}

// runBrowserFlowNonce runs runBrowserFlow, recording the authorization
// request's nonce before the callback so a token endpoint can sign it.
func runBrowserFlowNonce(t *testing.T, name string, p auth.OAuthProvider, nonce *string) browserFlow {
	t.Helper()
	p.CustomizeAuthorization = func(u *url.URL) { *nonce = u.Query().Get("nonce") }
	return runBrowserFlow(t, name, p)
}

// A preset's authorization endpoint can point elsewhere, such as a sandbox,
// while its scopes, parameters and token endpoint stay.
func TestPresetAuthorizationEndpointOverride(t *testing.T) {
	exchanges := 0
	p := GitHub("client", "secret")
	p.Config.Endpoint.AuthURL = "https://sandbox.github.example/login/oauth/authorize"
	p.AuthorizationParams.Set("allow_signup", "false")
	p.HTTPClient = newFake(t, map[string]func(*http.Request) (int, string){
		"https://github.com/login/oauth/access_token": func(*http.Request) (int, string) {
			exchanges++
			return 200, `{"access_token":"gho_x","token_type":"bearer"}`
		},
		"https://api.github.com/user":        fixed(200, `{"id":5,"login":"octo"}`),
		"https://api.github.com/user/emails": fixed(200, `[{"email":"octo@example.org","primary":true,"verified":true}]`),
	}).client()
	f := runBrowserFlow(t, "github", p)
	q := f.authorize.Query()
	if f.authorize.Host != "sandbox.github.example" || q.Get("scope") != "read:user user:email" || q.Get("allow_signup") != "false" || q.Get("client_id") != "client" {
		t.Fatal("the overridden authorization endpoint lost the preset's request:", f.authorize)
	}
	if signedInUser(t, f).Email != "octo@example.org" || exchanges != 1 {
		t.Fatal("the code was not exchanged at the preset's token endpoint")
	}
	// Linking another account authorizes at the same endpoint.
	var link struct{ URL string }
	if f.call(t, "POST", "/link-social", `{"provider":"github","callbackURL":"/done"}`, &link) != 200 {
		t.Fatal("the link did not start")
	}
	if u, err := url.Parse(link.URL); err != nil || u.Host != "sandbox.github.example" || u.Query().Get("scope") != "read:user user:email" {
		t.Fatal("the link authorized at", link.URL)
	}
}

// AppleWithOptions needs a client ID and secret, and a native ID token for
// the Services ID signs in directly while another audience answers 401.
func TestAppleClientID(t *testing.T) {
	for name, opts := range map[string]AppleOptions{"no client ID": {ClientSecret: "secret"}, "no client secret": {ClientID: "client"}} {
		if _, err := AppleWithOptions(opts); err == nil {
			t.Error("AppleWithOptions accepted", name)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Algorithm: "RS256", Use: "sig"}}})
	p, err := AppleWithOptions(AppleOptions{ClientID: "com.example.services", ClientSecret: "secret", HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://appleid.apple.com/auth/keys" {
			t.Fatalf("unexpected Apple request %s", r.URL)
		}
		return textResponse(200, "application/json", string(jwks)), nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	host := newGenericHost(t, "apple", p)
	sign := func(aud string) string {
		return signedClaims(t, key, "https://appleid.apple.com", "apple-subject", "nonce-1", map[string]any{"aud": aud, "email": "person@example.org", "email_verified": "true"})
	}
	if res := host.post("/sign-in/social", `{"provider":"apple","idToken":{"token":"`+sign("com.example.services")+`","nonce":"nonce-1"}}`, nil); res.Code != 200 {
		t.Fatal("a native token for the Services ID was refused:", res.Code, res.Body)
	}
	if res := host.post("/sign-in/social", `{"provider":"apple","idToken":{"token":"`+sign("com.example.other")+`","nonce":"nonce-1"}}`, nil); res.Code != 401 {
		t.Fatal("a native token for another audience answered", res.Code, res.Body)
	}
}

// genericHost serves auth with one provider on an in-memory SQLite store.
type genericHost struct {
	t     *testing.T
	h     *auth.Auth
	store *sqlite.Store
}

func newGenericHost(t *testing.T, name string, p auth.OAuthProvider, edit ...func(*auth.Options)) *genericHost {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	off := false
	opts := auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: "https://app.example.org", RateLimit: &off, EmailAndPassword: true, SocialProviders: map[string]auth.OAuthProvider{name: p}}
	for _, e := range edit {
		e(&opts)
	}
	h, err := auth.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return &genericHost{t: t, h: h, store: store}
}

func (g *genericHost) post(path, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "https://app.example.org/api/auth"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://app.example.org")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	res := httptest.NewRecorder()
	g.h.ServeHTTP(res, req)
	return res
}

// A Kakao SDK ID token for an email a verified user already owns does not
// link to that user unless Kakao is a trusted provider, since Kakao emails
// are unverified.
func TestKakaoTrustedLinking(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Algorithm: "RS256", Use: "sig"}}})
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != kakaoKeys {
			t.Fatalf("unexpected request %s", r.URL)
		}
		return textResponse(200, "application/json", string(jwks)), nil
	})}
	for _, trusted := range []bool{false, true} {
		host := newGenericHost(t, "kakao", Kakao("rest-key", "", KakaoOptions{HTTPClient: client}), func(o *auth.Options) {
			if trusted {
				o.TrustedProviders = []string{"kakao"}
			}
		})
		owner, err := host.h.SignUpEmail(t.Context(), auth.SignUpInput{Name: "Kim", Email: "kim@example.org", Password: "local fixture password"}, auth.RequestMeta{})
		if err != nil {
			t.Fatal(err)
		}
		if err := host.store.VerifyAccountEmail(t.Context(), owner.User.ID, "kim@example.org", time.Now()); err != nil {
			t.Fatal(err)
		}
		token := signedClaims(t, key, kakaoIssuer, "4242", "n", map[string]any{"aud": "rest-key", "email": "kim@example.org", "nickname": "Kim"})
		res := host.post("/sign-in/social", `{"provider":"kakao","idToken":{"token":"`+token+`","nonce":"n"}}`, nil)
		accounts, err := host.store.ListUserAccounts(t.Context(), owner.User.ID)
		if err != nil {
			t.Fatal(err)
		}
		linked := false
		for _, a := range accounts {
			linked = linked || a.ProviderID == "kakao"
		}
		if trusted != (res.Code == 200) || trusted != linked {
			t.Fatalf("with trusted=%v the Kakao token answered %d and linked=%v: %s", trusted, res.Code, linked, res.Body)
		}
	}
}

// LinkedIn's email and its verification are optional: a profile without
// email_verified is unverified, and one without an email is refused.
func TestLinkedInOptionalEmail(t *testing.T) {
	got, err := mapProfile("linkedin", profileData{"sub": "li-1", "email": "p@example.org", "name": "P"})
	if err != nil || got.Email != "p@example.org" || got.EmailVerified {
		t.Fatalf("a profile without email_verified gave %+v %v", got, err)
	}
	if got, err := mapProfile("linkedin", profileData{"sub": "li-1", "name": "P"}); err != nil || got.Email != "" {
		t.Fatalf("a profile without an email gave %+v %v", got, err)
	}
	e := catalog["linkedin"]
	refused(t, runBrowserFlow(t, "linkedin", preset(t, "linkedin", "secret", newFake(t, map[string]func(*http.Request) (int, string){
		e.Token: fixed(200, `{"access_token":"a","token_type":"bearer"}`), e.Profile: fixed(200, `{"sub":"li-1","name":"No Email"}`)}))), "email_not_found", "a LinkedIn profile without an email")
}

// signIn starts at path with body and cookies, completes the provider
// callback, and returns the callback answer.
func (g *genericHost) signIn(name, path, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	g.t.Helper()
	start := g.post(path, body, cookies)
	target, err := url.Parse(start.Header().Get("Location"))
	if start.Code != 200 || err != nil || target.Host == "" {
		var out struct{ URL string }
		json.Unmarshal(start.Body.Bytes(), &out)
		target, err = url.Parse(out.URL)
		if start.Code != 200 || err != nil || target.Host == "" {
			g.t.Fatalf("start %d %s", start.Code, start.Body)
		}
	}
	callback := httptest.NewRequest("GET", "https://app.example.org/api/auth/callback/"+name+"?"+url.Values{"code": {"provider-code"}, "state": {target.Query().Get("state")}}.Encode(), nil)
	for _, c := range append(start.Result().Cookies(), cookies...) {
		callback.AddCookie(c)
	}
	done := httptest.NewRecorder()
	g.h.ServeHTTP(done, callback)
	return done
}

// Linking Notion again for the identity a user already owns refreshes its
// credentials on the one account when Notion is trusted; untrusted, its
// unverified email cannot link, as in another runtime.
func TestNotionRelink(t *testing.T) {
	e := catalog["notion"]
	for _, trusted := range []bool{false, true} {
		token := "first"
		fake := newFake(t, map[string]func(*http.Request) (int, string){
			e.Token: func(*http.Request) (int, string) {
				return 200, `{"access_token":"` + token + `","token_type":"bearer"}`
			},
			e.Profile: fixed(200, `{"bot":{"owner":{"user":{"id":"notion-1","name":"N","person":{"email":"n@example.org"}}}}}`),
		})
		host := newGenericHost(t, "notion", preset(t, "notion", "secret", fake), func(o *auth.Options) {
			if trusted {
				o.TrustedProviders = []string{"notion"}
			}
		})
		first := host.signIn("notion", "/sign-in/social", `{"provider":"notion","callbackURL":"/done"}`, nil)
		session := sessionCookies(first)
		if first.Header().Get("Location") != "/done" || len(session) == 0 {
			t.Fatal("the first Notion sign-in landed at", first.Header().Get("Location"))
		}
		token = "second"
		relinked := host.signIn("notion", "/link-social", `{"provider":"notion","callbackURL":"/linked","errorCallbackURL":"/oops"}`, session)
		location := relinked.Header().Get("Location")
		if !trusted {
			if !strings.Contains(location, "error=unable_to_link_account") {
				t.Fatal("an untrusted Notion re-link landed at", location)
			}
			continue
		}
		if location != "/linked" {
			t.Fatal("a trusted Notion re-link landed at", location)
		}
		read := httptest.NewRequest("GET", "https://app.example.org/api/auth/get-session", nil)
		for _, c := range session {
			read.AddCookie(c)
		}
		current, err := host.h.GetSession(t.Context(), read.Header)
		if err != nil || current == nil {
			t.Fatal(err)
		}
		accounts, err := host.store.ListUserAccounts(t.Context(), current.User.ID)
		if err != nil || len(accounts) != 1 {
			t.Fatalf("the re-link left accounts %+v %v", accounts, err)
		}
		access := host.post("/get-access-token", `{"accountId":"`+accounts[0].ID+`"}`, session)
		if !strings.Contains(access.Body.String(), `"accessToken":"second"`) {
			t.Fatal("the re-link did not store the new token:", access.Body.String())
		}
	}
}

// Vercel stores a refresh token it returns, but tokens are not refreshed,
// as in another runtime.
func TestVercelRefreshTokenKept(t *testing.T) {
	e := catalog["vercel"]
	f := runBrowserFlow(t, "vercel", preset(t, "vercel", "secret", newFake(t, map[string]func(*http.Request) (int, string){
		e.Token:   fixed(200, `{"access_token":"a","refresh_token":"r","token_type":"bearer","expires_in":3600}`),
		e.Profile: fixed(200, `{"sub":"v-1","email":"v@example.org","email_verified":true,"name":"V"}`),
	})))
	user := signedInUser(t, f)
	var accounts []struct{ ID string }
	f.call(t, "GET", "/list-accounts", "", &accounts)
	var refused struct{ Code string }
	if len(accounts) != 1 || f.call(t, "POST", "/refresh-token", `{"accountId":"`+accounts[0].ID+`"}`, &refused) != 400 || refused.Code != "TOKEN_REFRESH_NOT_SUPPORTED" {
		t.Fatalf("a Vercel refresh answered %+v", refused)
	}
	if row, err := f.store.ProviderCredential(context.Background(), user.ID, accounts[0].ID); err != nil || row.RefreshToken != "r" {
		t.Fatalf("the stored Vercel refresh token is %q (%v)", row.RefreshToken, err)
	}
}

// LINE sends a forwarding redirect URL a host configures, and added or
// replaced scopes.
func TestLINERedirectAndScopes(t *testing.T) {
	p := LINE("channel", "secret")
	p.Config.RedirectURL = "https://forward.example.org/line/callback"
	p.Config.Scopes = append(p.Config.Scopes, "custom")
	q := startAuthorization(t, "line", p, nil).Query()
	if q.Get("redirect_uri") != "https://forward.example.org/line/callback" || q.Get("scope") != "openid profile email custom" || q.Get("client_id") != "channel" {
		t.Fatal("LINE did not send the configured redirect URL and scopes:", q)
	}
	p = LINE("channel", "secret")
	p.Config.Scopes = []string{"openid", "profile"}
	if q := startAuthorization(t, "line", p, nil).Query(); q.Get("scope") != "openid profile" {
		t.Fatal("LINE did not send only the configured scopes:", q.Get("scope"))
	}
}

// Reddit's code exchange, refresh and profile request all name this library
// in User-Agent, since Reddit refuses generic agents.
func TestRedditUserAgent(t *testing.T) {
	e := catalog["reddit"]
	agents := map[string]string{}
	f := runBrowserFlow(t, "reddit", preset(t, "reddit", "secret", newFake(t, map[string]func(*http.Request) (int, string){
		e.Token: func(r *http.Request) (int, string) {
			_ = r.ParseForm()
			agents[r.PostForm.Get("grant_type")] = r.Header.Get("User-Agent")
			return 200, `{"access_token":"a","refresh_token":"r","token_type":"bearer","expires_in":3600}`
		},
		e.Profile: func(r *http.Request) (int, string) {
			agents["profile"] = r.Header.Get("User-Agent")
			return 200, `{"id":"r-1","name":"redditor"}`
		},
	})))
	signedInUser(t, f)
	var accounts []struct{ ID string }
	f.call(t, "GET", "/list-accounts", "", &accounts)
	if len(accounts) != 1 || f.call(t, "POST", "/refresh-token", `{"accountId":"`+accounts[0].ID+`"}`, nil) != 200 {
		t.Fatal("the Reddit refresh failed")
	}
	for _, step := range []string{"authorization_code", "refresh_token", "profile"} {
		if agents[step] != "plain-auth" {
			t.Errorf("the Reddit %s request sent User-Agent %q", step, agents[step])
		}
	}
}

// Notion always authorizes with owner=user, whatever a call's
// additionalParams say.
func TestNotionOwnerPinned(t *testing.T) {
	p, err := New("notion", "client", "secret")
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []map[string]any{nil, {"additionalParams": map[string]any{"owner": "workspace"}}} {
		if q := startAuthorization(t, "notion", p, body).Query(); q.Get("owner") != "user" || len(q["owner"]) != 1 {
			t.Fatalf("Notion authorized with owner %q for %v", q["owner"], body)
		}
	}
}

// An Apple provider without a client ID is refused when the instance is
// built, before any sign-in can start.
func TestAppleNeedsClientID(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: "https://app.example.org", SocialProviders: map[string]auth.OAuthProvider{"apple": Apple("", "secret")}}); err == nil {
		t.Fatal("an Apple provider without a client ID was accepted")
	}
}

// A Facebook profile without an email goes to the error callback with
// email_not_found and no session, and a wrapped Resolve that supplies a
// fallback email lets the sign-in complete.
func TestFacebookMissingEmail(t *testing.T) {
	e := catalog["facebook"]
	fake := func() *fakeProvider {
		return newFake(t, map[string]func(*http.Request) (int, string){
			e.Token:   fixed(200, `{"access_token":"a","token_type":"bearer","expires_in":3600}`),
			e.Profile: fixed(200, `{"id":"fb-1","name":"No Email"}`),
			"https://graph.facebook.com/debug_token?access_token=client%7Csecret&input_token=a": fixed(200, `{"data":{"app_id":"client","user_id":"fb-1","is_valid":true}}`),
		})
	}
	refused(t, runBrowserFlow(t, "facebook", preset(t, "facebook", "secret", fake())), "email_not_found", "a Facebook profile without an email")
	p := preset(t, "facebook", "secret", fake())
	resolve := p.Resolve
	p.Resolve = func(ctx context.Context, tok *oauth2.Token, nonce string) (auth.OAuthProfile, error) {
		profile, err := resolve(ctx, tok, nonce)
		if err == nil && profile.Email == "" {
			profile.Email = profile.Subject + "@facebook.placeholder.invalid"
		}
		return profile, err
	}
	if user := signedInUser(t, runBrowserFlow(t, "facebook", p)); user.Email != "fb-1@facebook.placeholder.invalid" {
		t.Fatal("the fallback email signed in as", user.Email)
	}
}

// A WeChat refresh answered with an errcode fails /refresh-token and keeps
// the stored tokens.
func TestWeChatRefreshError(t *testing.T) {
	e := catalog["wechat"]
	f := runBrowserFlow(t, "wechat", preset(t, "wechat", "secret", newFake(t, map[string]func(*http.Request) (int, string){
		e.Token:       fixed(200, `{"access_token":"a","refresh_token":"r","openid":"open-1","unionid":"u-1","scope":"snsapi_login","expires_in":7200}`),
		e.Profile:     fixed(200, `{"openid":"open-1","unionid":"u-1","nickname":"Open"}`),
		e.Refresh.URL: fixed(200, `{"errcode":40030,"errmsg":"invalid refresh_token"}`),
	})))
	user := signedInUser(t, f)
	var accounts []struct{ ID string }
	f.call(t, "GET", "/list-accounts", "", &accounts)
	var refused struct{ Code string }
	if len(accounts) != 1 || f.call(t, "POST", "/refresh-token", `{"accountId":"`+accounts[0].ID+`"}`, &refused) != 400 || refused.Code != "FAILED_TO_REFRESH_ACCESS_TOKEN" {
		t.Fatalf("a refused WeChat refresh answered %+v", refused)
	}
	if row, err := f.store.ProviderCredential(context.Background(), user.ID, accounts[0].ID); err != nil || row.RefreshToken != "r" || row.AccessToken != "a" {
		t.Fatalf("the refused refresh changed the stored tokens: %+v %v", row, err)
	}
}

// The Microsoft and Reddit presets carry token request settings, so a host
// that replaces their refresh clears those first; New names the setting
// otherwise.
func TestPresetTokenSettingsWithCustomRefresh(t *testing.T) {
	refresh := func(context.Context, oauth2.Config, string) (*oauth2.Token, error) { return nil, errors.New("unused") }
	microsoft, err := Microsoft("client", "secret", MicrosoftOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reddit := Reddit("client", "secret", RedditOptions{})
	for name, p := range map[string]auth.OAuthProvider{"microsoft": microsoft, "reddit": reddit} {
		store, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		build := func(p auth.OAuthProvider) error {
			_, err := auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: "https://app.example.org", SocialProviders: map[string]auth.OAuthProvider{name: p}})
			return err
		}
		p.Refresh = refresh
		if err := build(p); err == nil || !strings.Contains(err.Error(), "cannot be combined with") {
			t.Errorf("%s with only a custom Refresh: %v", name, err)
		}
		p.RefreshParams, p.TokenHeaders = nil, nil
		if err := build(p); err != nil {
			t.Errorf("%s with a custom Refresh and its settings cleared: %v", name, err)
		}
	}
	// Microsoft's RefreshParams can stay beside an own ExchangeCode, while
	// its client assertion refuses an own Refresh whatever else is cleared.
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	build := func(p auth.OAuthProvider) error {
		_, err := auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: "https://app.example.org", SocialProviders: map[string]auth.OAuthProvider{"microsoft": p}})
		return err
	}
	exchanging := microsoft
	exchanging.ExchangeCode = func(context.Context, oauth2.Config, string, string, url.Values) (*oauth2.Token, error) {
		return nil, errors.New("unused")
	}
	if err := build(exchanging); err != nil || exchanging.RefreshParams == nil {
		t.Error("Microsoft with an own ExchangeCode and its RefreshParams:", err)
	}
	asserted, err := Microsoft("client", "", MicrosoftOptions{ClientAssertion: func(context.Context, auth.TokenRequest) (string, error) { return "assertion", nil }})
	if err != nil {
		t.Fatal(err)
	}
	asserted.Refresh, asserted.RefreshParams = refresh, nil
	if err := build(asserted); err == nil {
		t.Error("Microsoft with a client assertion accepted an own Refresh")
	}
}
