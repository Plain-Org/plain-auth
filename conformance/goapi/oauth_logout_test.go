package goapi_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	"github.com/Plain-Org/plain-auth/client"
	"github.com/Plain-Org/plain-auth/providers"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

func TestProviderLogoutRevokesOwnerSession(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h := httptest.NewUnstartedServer(nil)
	base := "http://" + h.Listener.Addr().String()
	profile := auth.OAuthProfile{Subject: "user", Email: "jo@example.org", Name: "Jo"}
	p := auth.OAuthProvider{Config: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{AuthURL: "https://id.example/authorize", TokenURL: "https://id.example/token"}}, EndSessionEndpoint: "https://id.example/end?tenant=work", PostLogoutRedirectURI: "/bye",
		Resolve: func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) { return profile, nil },
		VerifyIDToken: func(context.Context, string, string) (auth.OAuthProfile, time.Time, error) {
			return profile, time.Now().Add(time.Hour), nil
		},
	}
	api, err := auth.New(auth.Options{BaseURL: base, BasePath: "/account", Secret: strings.Repeat("x", 32), Store: store, EncryptOAuthTokens: true, SocialProviders: map[string]auth.OAuthProvider{"work": p}})
	if err != nil {
		t.Fatal(err)
	}
	h.Config.Handler = api
	h.Start()
	defer h.Close()
	for _, disable := range []bool{true, false} {
		c, err := client.New(base+"/account", nil)
		if err != nil {
			t.Fatal(err)
		}
		raw := "test.id-grant.signature"
		if disable {
			raw = "test.id-grant-one.signature"
		}
		_, err = c.SignInSocial(t.Context(), client.SocialSignInRequest{Provider: "work", IDToken: &client.SocialIDToken{Token: raw, Nonce: "bound"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.SignOutProvider(t.Context(), client.ProviderSignOutRequest{CallbackURL: "https://foreign.example/return"}); err == nil {
			t.Fatal("accepted external return URI")
		}
		in := client.ProviderSignOutRequest{DisableRedirect: disable, State: "return-123"}
		returnPath := "/bye"
		if disable {
			in.CallbackURL = "/return"
			returnPath = in.CallbackURL
		}
		result, err := c.SignOutProvider(t.Context(), in)
		if err != nil || !result.Success || result.Redirect == disable {
			t.Fatal(result, err)
		}
		location, err := url.Parse(result.URL)
		if err != nil {
			t.Fatal(err)
		}
		q := location.Query()
		if location.Host != "id.example" || location.Path != "/end" || q.Get("tenant") != "work" || q.Get("id_token_hint") != raw || q.Get("state") != "return-123" || q.Get("client_id") != "client" || q.Get("post_logout_redirect_uri") != base+returnPath {
			t.Fatal("incorrect end-session request")
		}
		session, err := c.GetSession(t.Context())
		if err != nil || session != nil {
			t.Fatal("local session still present", err)
		}
		again, err := c.SignOutProvider(t.Context(), in)
		if err != nil || again.URL != "" || !again.Success {
			t.Fatal("signed-out user received a provider hint", err)
		}
	}
}

// DisableProviderLogout keeps a provider's end-session endpoint out of
// sign-out: the local session ends and no provider URL is returned, also when
// another configured provider still offers logout.
func TestDisableProviderLogout(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h := httptest.NewUnstartedServer(nil)
	base := "http://" + h.Listener.Addr().String()
	provider := func(subject string, disable bool) auth.OAuthProvider {
		profile := auth.OAuthProfile{Subject: subject, Email: subject + "@example.org", Name: "Jo"}
		return auth.OAuthProvider{Config: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{AuthURL: "https://id.example/authorize", TokenURL: "https://id.example/token"}},
			EndSessionEndpoint: "https://id.example/end", DisableProviderLogout: disable,
			Resolve: func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) { return profile, nil },
			VerifyIDToken: func(context.Context, string, string) (auth.OAuthProfile, time.Time, error) {
				return profile, time.Now().Add(time.Hour), nil
			},
		}
	}
	for _, providers := range []map[string]auth.OAuthProvider{
		{"work": provider("worker", true)},
		{"work": provider("worker", true), "open": provider("other", false)},
	} {
		api, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("x", 32), Store: store, SocialProviders: providers})
		if err != nil {
			t.Fatal(err)
		}
		h.Config.Handler = api
		if h.URL == "" {
			h.Start()
			defer h.Close()
		}
		c, err := client.New(base+"/api/auth", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.SignInSocial(t.Context(), client.SocialSignInRequest{Provider: "work", IDToken: &client.SocialIDToken{Token: "grant-" + strings.Repeat("w", len(providers)), Nonce: "bound"}}); err != nil {
			t.Fatal(err)
		}
		result, err := c.SignOutProvider(t.Context(), client.ProviderSignOutRequest{})
		if err != nil || !result.Success || result.URL != "" || result.Redirect {
			t.Fatal("a provider with logout disabled was offered for sign-out", result, err)
		}
		if session, err := c.GetSession(t.Context()); err != nil || session != nil {
			t.Fatal("the local session survived", err)
		}
	}
}

// Sign-out offers the end-session endpoint of the most recently updated
// linked account: a discovered provider's endpoint comes from its discovery
// document, a hand-configured one from its options. Without
// disableRedirect the answer also sets Location.
func TestProviderLogoutPicksLatestAccount(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize", "token_endpoint": idp.URL + "/token",
				"jwks_uri": idp.URL + "/keys", "end_session_endpoint": idp.URL + "/logout", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	discovered, err := providers.OpenIDConnect(t.Context(), idp.URL, "client", "secret")
	if err != nil {
		t.Fatal(err)
	}
	idToken := func(nonce string) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": idp.URL, "aud": "client", "sub": "person", "nonce": nonce, "email": "jo@example.org", "email_verified": true,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
		token.Header["kid"] = "k"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	manualProfile := auth.OAuthProfile{Subject: "manual-person", Email: "jo@example.org", EmailVerified: true, Name: "Jo"}
	manual := auth.OAuthProvider{Config: oauth2.Config{ClientID: "manual", Endpoint: oauth2.Endpoint{AuthURL: "https://manual.example/authorize", TokenURL: "https://manual.example/token"}},
		EndSessionEndpoint: "https://logout.manual.example/end",
		Resolve:            func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) { return manualProfile, nil },
		VerifyIDToken: func(context.Context, string, string) (auth.OAuthProfile, time.Time, error) {
			return manualProfile, time.Now().Add(time.Hour), nil
		},
	}
	local := manual
	local.Config.ClientID, local.EndSessionEndpoint, local.DisableProviderLogout = "local", "https://logout.local.example/end", true
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h := httptest.NewUnstartedServer(nil)
	base := "http://" + h.Listener.Addr().String()
	api, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("x", 32), Store: store, SocialProviders: map[string]auth.OAuthProvider{"oidc": discovered, "manual": manual, "local": local}})
	if err != nil {
		t.Fatal(err)
	}
	h.Config.Handler = api
	h.Start()
	defer h.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c, err := client.New(base+"/api/auth", browser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignInSocial(t.Context(), client.SocialSignInRequest{Provider: "oidc", IDToken: &client.SocialIDToken{Token: idToken("n1"), Nonce: "n1"}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	const manualToken = "manual.id-token.signature"
	if _, err := c.LinkSocial(t.Context(), client.SocialSignInRequest{Provider: "manual", IDToken: &client.SocialIDToken{Token: manualToken, Nonce: "m1"}}); err != nil {
		t.Fatal(err)
	}
	// The linked account is the latest, and a plain sign-out redirects.
	signOut := func(body string) (*http.Response, auth.ProviderLogoutResult) {
		t.Helper()
		req, err := http.NewRequest("POST", base+"/api/auth/sign-out", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		res, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out auth.ProviderLogoutResult
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return res, out
	}
	res, out := signOut(`{}`)
	if res.StatusCode != 200 || !out.Success || !out.Redirect || out.URL == "" || res.Header.Get("Location") != out.URL {
		t.Fatal("a sign-out without disableRedirect did not redirect", res.StatusCode, out, res.Header.Get("Location"))
	}
	if u, err := url.Parse(out.URL); err != nil || u.Scheme+"://"+u.Host+u.Path != "https://logout.manual.example/end" || u.Query().Get("id_token_hint") != manualToken || u.Query().Has("post_logout_redirect_uri") {
		t.Fatal("sign-out did not end the latest account's provider session", out.URL)
	}
	if session, err := c.GetSession(t.Context()); err != nil || session != nil {
		t.Fatal("the local session survived", err)
	}
	// Signing in through the discovered provider makes its account the latest.
	time.Sleep(5 * time.Millisecond)
	fresh := idToken("n2")
	if _, err := c.SignInSocial(t.Context(), client.SocialSignInRequest{Provider: "oidc", IDToken: &client.SocialIDToken{Token: fresh, Nonce: "n2"}}); err != nil {
		t.Fatal(err)
	}
	// A newer account whose provider disables logout is passed over.
	time.Sleep(5 * time.Millisecond)
	if _, err := c.LinkSocial(t.Context(), client.SocialSignInRequest{Provider: "local", IDToken: &client.SocialIDToken{Token: "local.id-token.signature", Nonce: "l1"}}); err != nil {
		t.Fatal(err)
	}
	res, result := signOut(`{"disableRedirect":true,"callbackURL":"/after","state":"s"}`)
	if res.StatusCode != 200 || !result.Success || result.Redirect || res.Header.Get("Location") != "" {
		t.Fatal("a sign-out with disableRedirect redirected", res.StatusCode, result, res.Header.Get("Location"))
	}
	u, err := url.Parse(result.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != idp.URL+"/logout" || q.Get("id_token_hint") != fresh || q.Get("client_id") != "client" || q.Get("post_logout_redirect_uri") != base+"/after" || q.Get("state") != "s" {
		t.Fatal("sign-out did not use the discovered end-session endpoint", result.URL)
	}
	if session, err := c.GetSession(t.Context()); err != nil || session != nil {
		t.Fatal("the local session survived", err)
	}
}
