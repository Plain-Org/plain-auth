package goapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	"github.com/Plain-Org/plain-auth/providers"
	"golang.org/x/oauth2"
)

// A preset's fields are plain data: replacing VerifyIDToken replaces its
// key check, replacing Config.Scopes drops its default scopes, and
// AuthorizationParams adds a prompt to every authorization URL. The custom
// verifier's refusal and a missing nonce answer INVALID_TOKEN without a
// session, and a verified token without an email answers
// USER_EMAIL_NOT_FOUND.
func TestProviderPresetOptions(t *testing.T) {
	var mu sync.Mutex
	var verified []string
	google := providers.Google("client", "secret")
	google.VerifyIDToken = func(_ context.Context, raw, nonce string) (authn.OAuthProfile, time.Time, error) {
		mu.Lock()
		verified = append(verified, raw+"|"+nonce)
		mu.Unlock()
		switch raw {
		case "refused":
			return authn.OAuthProfile{}, time.Time{}, errors.New("not ours")
		case "no-email":
			return authn.OAuthProfile{Subject: "no-email"}, time.Now().Add(time.Hour), nil
		}
		return authn.OAuthProfile{Subject: raw, Email: raw + "@example.test", EmailVerified: true, Name: "Person"}, time.Now().Add(time.Hour), nil
	}
	google.Config.Scopes = []string{"openid"}
	google.AuthorizationParams = url.Values{"prompt": {"select_account consent"}}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	off := false
	auth, err := authn.New(authn.Options{BaseURL: "https://auth.example", Store: store, Secret: strings.Repeat("s", 32), RateLimit: &off, EmailAndPassword: true,
		SocialProviders: map[string]authn.OAuthProvider{"google": google}})
	if err != nil {
		t.Fatal(err)
	}
	c := sessionClient{t, auth}
	start := func(path, cookie string) url.Values {
		t.Helper()
		var out struct{ URL string }
		if err := json.NewDecoder(c.post(path, `{"provider":"google","callbackURL":"/"}`, cookie, 200).Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(out.URL)
		if err != nil {
			t.Fatal(err)
		}
		return u.Query()
	}
	if q := start("/sign-in/social", ""); q.Get("scope") != "openid" || q.Get("prompt") != "select_account consent" {
		t.Fatal("the sign-in authorization asked for", q.Get("scope"), q.Get("prompt"))
	}
	for token, code := range map[string]string{"refused": "INVALID_TOKEN", "no-email": "USER_EMAIL_NOT_FOUND"} {
		r := c.post("/sign-in/social", `{"provider":"google","idToken":{"token":"`+token+`","nonce":"n"}}`, "", 401)
		if got, _, _ := errorBody(t, r); got != code || len(r.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("ID token", token, "answered", got, r.Header.Values("Set-Cookie"))
		}
	}
	if code, _, _ := errorBody(t, c.post("/sign-in/social", `{"provider":"google","idToken":{"token":"ada","nonce":""}}`, "", 401)); code != "INVALID_TOKEN" {
		t.Fatal("an ID token without a nonce answered", code)
	}
	if _, err := store.FindAccountUser(t.Context(), "refused@example.test"); err == nil {
		t.Fatal("a refused ID token created an account")
	}
	r := c.post("/sign-in/social", `{"provider":"google","idToken":{"token":"ada","nonce":"n"}}`, "", 200)
	var cookie string
	for _, ck := range r.Cookies() {
		if strings.HasSuffix(ck.Name, "session_token") {
			cookie = ck.Name + "=" + ck.Value
		}
	}
	mu.Lock()
	seen := verified[len(verified)-1]
	mu.Unlock()
	if seen != "ada|n" || c.user(cookie) != "ada@example.test" {
		t.Fatal("the custom verifier saw", seen)
	}
	if q := start("/link-social", cookie); q.Get("prompt") != "select_account consent" || q.Get("scope") != "openid" {
		t.Fatal("the link authorization asked for", q.Get("scope"), q.Get("prompt"))
	}
}

// The provider credential routes need a session and an account of a
// configured provider that holds the token asked for.
func TestProviderCredentialErrors(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	google := providers.Google("client", "secret")
	google.VerifyIDToken = func(_ context.Context, raw, _ string) (authn.OAuthProfile, time.Time, error) {
		return authn.OAuthProfile{Subject: raw, Email: raw + "@example.test", EmailVerified: true, Name: "Person"}, time.Now().Add(time.Hour), nil
	}
	off := false
	auth, err := authn.New(authn.Options{BaseURL: "https://auth.example", Store: store, Secret: strings.Repeat("s", 32), RateLimit: &off, EmailAndPassword: true,
		SocialProviders: map[string]authn.OAuthProvider{"google": google}})
	if err != nil {
		t.Fatal(err)
	}
	c := sessionClient{t, auth}
	c.post("/sign-up/email", `{"name":"Carl","email":"carl@example.test","password":"`+sessionEndpointPassword+`"}`, "", 200)
	cookie, _ := c.signIn("carl@example.test")
	// An ID-token link stores no access or refresh token.
	c.post("/link-social", `{"provider":"google","idToken":{"token":"carl","nonce":"n"}}`, cookie, 200)
	accounts := accountsOf(t, c, cookie)
	if accounts["credential"] == "" || accounts["google"] == "" {
		t.Fatal("unexpected accounts", accounts)
	}
	// The selector is validated first, as in the reference, then the session.
	if _, message, _ := errorBody(t, c.get("/account-info", cookie, 400)); message != "Select exactly one account" {
		t.Fatal("account-info without a selector answered", message)
	}
	if code, _, _ := errorBody(t, c.get("/account-info?accountId="+url.QueryEscape(accounts["google"]), "", 401)); code != "UNAUTHORIZED" {
		t.Fatal("an anonymous account-info answered", code)
	}
	// Token routes take exactly one selector: accountId or the account cookie.
	for _, path := range []string{"/get-access-token", "/refresh-token"} {
		for body, want := range map[string]string{
			`{}`:                      "Select exactly one account",
			`{"providerId":"google"}`: "Unknown account selector",
			`{"accountId":"` + accounts["google"] + `","useAccountCookie":true}`: "Select exactly one account",
		} {
			if code, message, _ := errorBody(t, c.post(path, body, cookie, 400)); code != "VALIDATION_ERROR" || message != want {
				t.Errorf("%s with %s answered %s %q", path, body, code, message)
			}
		}
	}
	for _, tc := range []struct {
		method, path, account, code string
	}{
		{"GET", "/account-info", "credential", "PROVIDER_NOT_CONFIGURED"},
		{"GET", "/account-info", "google", "ACCESS_TOKEN_NOT_FOUND"},
		{"POST", "/get-access-token", "credential", "PROVIDER_NOT_SUPPORTED"},
		{"POST", "/refresh-token", "credential", "PROVIDER_NOT_SUPPORTED"},
		{"POST", "/refresh-token", "google", "REFRESH_TOKEN_NOT_FOUND"},
	} {
		var r *http.Response
		if tc.method == "GET" {
			r = c.get(tc.path+"?accountId="+url.QueryEscape(accounts[tc.account]), cookie, 400)
		} else {
			r = c.post(tc.path, `{"accountId":"`+accounts[tc.account]+`"}`, cookie, 400)
		}
		if code, _, _ := errorBody(t, r); code != tc.code {
			t.Fatal(tc.method, tc.path, "for the", tc.account, "account answered", code, "want", tc.code)
		}
	}
	var api *authn.APIError
	if _, err := auth.GetAccessToken(t.Context(), nil, authn.AccountSelection{AccountID: accounts["google"]}); !errors.As(err, &api) || api.Code != "USER_ID_OR_SESSION_REQUIRED" {
		t.Fatal("a server call without a session or user answered", err)
	}
}

// /link-social checks its body, then the session, then the provider. A
// browser link answers the authorization URL, redirecting unless
// disableRedirect is set. An ID-token link that the provider refuses, whose
// profile has no email, or whose subject names no account answers 401 and
// links nothing.
func TestLinkSocialContract(t *testing.T) {
	google := providers.Google("client", "secret")
	google.VerifyIDToken = func(_ context.Context, raw, _ string) (authn.OAuthProfile, time.Time, error) {
		switch raw {
		case "refused":
			return authn.OAuthProfile{}, time.Time{}, errors.New("not ours")
		case "no-email":
			return authn.OAuthProfile{Subject: "no-email"}, time.Now().Add(time.Hour), nil
		case "no-subject":
			return authn.OAuthProfile{Subject: " ", Email: "dana@example.test", EmailVerified: true}, time.Now().Add(time.Hour), nil
		}
		return authn.OAuthProfile{Subject: raw, Email: "dana@example.test", EmailVerified: true, Name: "Dana"}, time.Now().Add(time.Hour), nil
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	off := false
	auth, err := authn.New(authn.Options{BaseURL: "https://auth.example", Store: store, Secret: strings.Repeat("s", 32), RateLimit: &off, EmailAndPassword: true,
		SocialProviders: map[string]authn.OAuthProvider{"google": google}})
	if err != nil {
		t.Fatal(err)
	}
	c := sessionClient{t, auth}
	c.post("/sign-up/email", `{"name":"Dana","email":"dana@example.test","password":"`+sessionEndpointPassword+`"}`, "", 200)
	cookie, _ := c.signIn("dana@example.test")
	if _, message, _ := errorBody(t, c.post("/link-social", `{"provider":"nope","disableRedirect":"yes"}`, "", 400)); message != "[body.disableRedirect] Invalid input: expected boolean, received string" {
		t.Fatal("a bad body answered", message)
	}
	for body, want := range map[string]string{
		`{"provider":"nope","idToken":"raw"}`:                        "[body.idToken] Invalid input: expected object, received string",
		`{"provider":"google","idToken":{}}`:                         "[body.idToken.token] Invalid input: expected string, received undefined",
		`{"provider":"nope","idToken":{"token":1}}`:                  "[body.idToken.token] Invalid input: expected string, received number",
		`{"provider":"google","idToken":{"token":"t","nonce":true}}`: "[body.idToken.nonce] Invalid input: expected string, received boolean",
	} {
		if _, message, _ := errorBody(t, c.post("/link-social", body, "", 400)); message != want {
			t.Fatal("a link with", body, "answered", message)
		}
	}
	if code, _, _ := errorBody(t, c.post("/link-social", `{"provider":"nope"}`, "", 401)); code != "UNAUTHORIZED" {
		t.Fatal("an anonymous link answered", code)
	}
	if code, _, _ := errorBody(t, c.post("/link-social", `{"provider":"nope"}`, cookie, 404)); code != "PROVIDER_NOT_FOUND" {
		t.Fatal("a link to an unknown provider answered", code)
	}
	var started struct {
		URL      string
		Redirect bool
	}
	r := c.post("/link-social", `{"provider":"google","callbackURL":"/"}`, cookie, 200)
	if err := json.NewDecoder(r.Body).Decode(&started); err != nil || !started.Redirect || started.URL == "" || r.Header.Get("Location") != started.URL {
		t.Fatal("a browser link answered", started, r.Header.Get("Location"), err)
	}
	r = c.post("/link-social", `{"provider":"google","callbackURL":"/","disableRedirect":true}`, cookie, 200)
	if err := json.NewDecoder(r.Body).Decode(&started); err != nil || started.Redirect || started.URL == "" || r.Header.Get("Location") != "" {
		t.Fatal("a link with disableRedirect answered", started, r.Header.Get("Location"), err)
	}
	if code, _, _ := errorBody(t, c.post("/link-social", `{"provider":"google","idToken":{"token":"dana"}}`, cookie, 401)); code != "INVALID_TOKEN" {
		t.Fatal("an ID-token link without a nonce answered", code)
	}
	for token, want := range map[string]string{"refused": "INVALID_TOKEN", "no-email": "USER_EMAIL_NOT_FOUND", "no-subject": "FAILED_TO_GET_USER_INFO"} {
		r := c.post("/link-social", `{"provider":"google","idToken":{"token":"`+token+`","nonce":"n"}}`, cookie, 401)
		if code, _, _ := errorBody(t, r); code != want {
			t.Fatal("an ID-token link with", token, "answered", code, "want", want)
		}
	}
	if accounts := accountsOf(t, c, cookie); len(accounts) != 1 || accounts["credential"] == "" {
		t.Fatal("a refused link left accounts", accounts)
	}
}

// A custom verifier reads the submitting request through
// IDTokenRequestFrom, without its body, so it can choose the audience from
// a header such as x-platform, for a direct sign-in and a link; outside a
// verification there is no request.
func TestIDTokenVerifierSeesRequest(t *testing.T) {
	if _, ok := authn.IDTokenRequestFrom(context.Background()); ok {
		t.Fatal("a request was found outside a verification")
	}
	apple := providers.Apple("services-id", "secret")
	apple.VerifyIDToken = func(ctx context.Context, raw, _ string) (authn.OAuthProfile, time.Time, error) {
		r, ok := authn.IDTokenRequestFrom(ctx)
		if !ok || r.Body != http.NoBody || r.ContentLength != 0 {
			return authn.OAuthProfile{}, time.Time{}, errors.New("no request")
		}
		audience := "services-id"
		if r.Header.Get("X-Platform") == "ios" {
			audience = "bundle-id"
		}
		subject, aud, _ := strings.Cut(raw, "@")
		if aud != audience {
			return authn.OAuthProfile{}, time.Time{}, errors.New("wrong audience")
		}
		return authn.OAuthProfile{Subject: subject, Email: subject + "@example.test", EmailVerified: true, Name: "Person"}, time.Now().Add(time.Hour), nil
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	off := false
	auth, err := authn.New(authn.Options{BaseURL: "https://auth.example", Store: store, Secret: strings.Repeat("s", 32), RateLimit: &off, EmailAndPassword: true,
		SocialProviders: map[string]authn.OAuthProvider{"apple": apple}})
	if err != nil {
		t.Fatal(err)
	}
	submit := func(path, token, platform, cookie string, status int) *http.Response {
		t.Helper()
		h := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}
		if platform != "" {
			h.Set("X-Platform", platform)
		}
		if cookie != "" {
			h.Set("Cookie", cookie)
		}
		return serve(t, auth, "POST", "/api/auth"+path, `{"provider":"apple","idToken":{"token":"`+token+`","nonce":"n"}}`, h, status)
	}
	submit("/sign-in/social", "ios-user@bundle-id", "ios", "", 200)
	submit("/sign-in/social", "web-user@services-id", "", "", 200)
	submit("/sign-in/social", "ios-user@bundle-id", "", "", 401)
	submit("/sign-in/social", "web-user@services-id", "ios", "", 401)
	signedUp := serve(t, auth, "POST", "/api/auth/sign-up/email", `{"name":"Sam","email":"linker@example.test","password":"local fixture password"}`, http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}, 200)
	var cookie string
	for _, c := range signedUp.Cookies() {
		if strings.HasSuffix(c.Name, "session_token") {
			cookie = c.Name + "=" + c.Value
		}
	}
	submit("/link-social", "linker@services-id", "ios", cookie, 401)
	submit("/link-social", "linker@bundle-id", "ios", cookie, 200)
}

// A provider's AuthorizationParams cannot set a parameter the sign-in
// manages, in any case; response_type and response_mode stay settable.
func TestReservedAuthorizationParams(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	build := func(params url.Values) error {
		p := providers.GitHub("client", "secret")
		p.AuthorizationParams = params
		_, err := authn.New(authn.Options{BaseURL: "https://auth.example", Store: store, Secret: strings.Repeat("s", 32), SocialProviders: map[string]authn.OAuthProvider{"github": p}})
		return err
	}
	for _, key := range []string{"state", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "nonce", "scope", "Scope", "STATE"} {
		if err := build(url.Values{key: {"x"}}); err == nil || !strings.Contains(err.Error(), "which the sign-in manages") {
			t.Errorf("AuthorizationParams %q answered %v", key, err)
		}
	}
	if err := build(url.Values{"response_type": {"code id_token"}, "response_mode": {"form_post"}, "prompt": {"consent"}}); err != nil {
		t.Fatal("allowed AuthorizationParams were refused:", err)
	}
}

// A hand-configured provider's authorization URL asks for response_type
// code by default, and AuthorizationParams replaces it on both sign-in and
// link authorization URLs.
func TestAuthorizationResponseType(t *testing.T) {
	for _, tc := range []struct {
		params url.Values
		want   string
	}{{nil, "code"}, {url.Values{"response_type": {"code id_token"}}, "code id_token"}} {
		store, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		provider := authn.OAuthProvider{Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: "https://id.example/authorize", TokenURL: "https://id.example/token"}},
			AuthorizationParams: tc.params,
			Resolve: func(context.Context, *oauth2.Token, string) (authn.OAuthProfile, error) {
				return authn.OAuthProfile{}, errors.New("unused")
			}}
		auth, err := authn.New(authn.Options{BaseURL: "https://auth.example", Store: store, Secret: strings.Repeat("s", 32), RateLimit: new(bool), EmailAndPassword: true,
			SocialProviders: map[string]authn.OAuthProvider{"local": provider}})
		if err != nil {
			t.Fatal(err)
		}
		c := sessionClient{t, auth}
		c.post("/sign-up/email", `{"name":"Dana","email":"dana@example.test","password":"`+sessionEndpointPassword+`"}`, "", 200)
		cookie, _ := c.signIn("dana@example.test")
		for _, start := range []struct{ path, cookie string }{{"/sign-in/social", ""}, {"/link-social", cookie}} {
			var started struct{ URL string }
			r := c.post(start.path, `{"provider":"local","callbackURL":"/","disableRedirect":true}`, start.cookie, 200)
			if err := json.NewDecoder(r.Body).Decode(&started); err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(started.URL)
			if err != nil || u.Query().Get("response_type") != tc.want {
				t.Fatalf("%s asked for response_type %q, want %q", start.path, u.Query().Get("response_type"), tc.want)
			}
		}
		store.Close()
	}
}
