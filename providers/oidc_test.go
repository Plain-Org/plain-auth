package providers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"golang.org/x/oauth2"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func TestDiscoveredOIDCDirectGrantAndExplicitLink(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer *httptest.Server
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer issuer.Close()
	p, err := OpenIDConnect(context.Background(), issuer.URL, "client", "secret")
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// A hand-configured provider beside it has no ID token verifier.
	manual := auth.OAuthProvider{Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: "https://manual.example/authorize", TokenURL: "https://manual.example/token"}}, UserInfoURL: "https://manual.example/userinfo"}
	handler, err := auth.New(auth.Options{Store: store, BaseURL: "http://app.example.org", Secret: strings.Repeat("s", 32), EmailAndPassword: true, SocialProviders: map[string]auth.OAuthProvider{"work": p, "manual": manual}})
	if err != nil {
		t.Fatal(err)
	}
	request := func(path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "http://app.example.org/api/auth/"+path, bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://app.example.org")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	email := "person@example.org"
	reg := request("sign-up/email", map[string]string{"name": "Person", "email": email, "password": "good-password-123"}, nil)
	if reg.Code != 200 {
		t.Fatalf("registration: %s", reg.Body.String())
	}
	var owner auth.AuthResult
	if err := json.Unmarshal(reg.Body.Bytes(), &owner); err != nil || owner.User.ID == "" {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	for _, c := range reg.Result().Cookies() {
		if c.Name == "authn.session_token" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}
	grant := func(email, subject, nonce string) map[string]any {
		claims := jwt.MapClaims{"iss": issuer.URL, "aud": "client", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "sub": subject, "nonce": nonce, "email": email, "name": "OIDC User", "email_verified": true}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "test"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"provider": "work", "idToken": map[string]string{"token": raw, "nonce": nonce}}
	}
	link := grant(email, "subject", "link-original")
	if res := request("link-social", link, nil); res.Code != 401 {
		t.Fatalf("anonymous link: %d", res.Code)
	}
	if res := request("link-social", grant("other@example.org", "other-subject", "link-other"), cookie); res.Code != 401 {
		t.Fatalf("foreign email link: %d %s", res.Code, res.Body)
	}
	if res := request("link-social", link, cookie); res.Code != 200 || len(res.Result().Cookies()) != 0 {
		t.Fatalf("explicit link: %d %s", res.Code, res.Body)
	}
	login := grant(email, "subject", "login")
	// An access or refresh token sent beside the ID token is ignored.
	login["idToken"].(map[string]string)["accessToken"] = "sent-access-token"
	login["idToken"].(map[string]string)["refreshToken"] = "sent-refresh-token"
	res := request("sign-in/social", login, nil)
	if res.Code != 200 {
		t.Fatalf("direct sign-in: %d %s", res.Code, res.Body)
	}
	var actual auth.AuthResult
	if err := json.Unmarshal(res.Body.Bytes(), &actual); err != nil || actual.User.ID != owner.User.ID || actual.Token == "" {
		t.Fatalf("unexpected identity %#v, %v", actual, err)
	}
	accounts, err := store.ListUserAccounts(t.Context(), owner.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, a := range accounts {
		if a.ProviderID != "work" {
			continue
		}
		checked++
		stored, err := store.ProviderCredential(t.Context(), owner.User.ID, a.ID)
		if err != nil || stored.AccessToken != "" || stored.RefreshToken != "" || stored.IDToken != login["idToken"].(map[string]string)["token"] {
			t.Fatalf("the direct sign-in stored access %q, refresh %q and an ID token %v: %v", stored.AccessToken, stored.RefreshToken, stored.IDToken != "", err)
		}
	}
	if checked != 1 {
		t.Fatal("the work account was not found:", accounts)
	}
	if res := request("sign-in/social", login, nil); res.Code != 401 {
		t.Fatalf("reused token: %d %s", res.Code, res.Body)
	}
	invalid := grant(email, "subject", "real")
	invalid["idToken"].(map[string]string)["nonce"] = "wrong"
	if res := request("sign-in/social", invalid, nil); res.Code != 401 {
		t.Fatalf("nonce mismatch: %d", res.Code)
	}
	// An ID token without an email signs nobody in.
	unnamed := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": issuer.URL, "aud": "client", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "sub": "no-email", "nonce": "no-email"})
	unnamed.Header["kid"] = "test"
	rawUnnamed, err := unnamed.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if res := request("sign-in/social", map[string]any{"provider": "work", "idToken": map[string]string{"token": rawUnnamed, "nonce": "no-email"}}, nil); res.Code != 401 || !strings.Contains(res.Body.String(), "USER_EMAIL_NOT_FOUND") || len(res.Result().Cookies()) != 0 {
		t.Fatalf("an ID token without an email answered %d %s", res.Code, res.Body)
	}
	// A provider without an ID token verifier refuses ID tokens.
	manualGrant := grant(email, "subject", "manual")
	manualGrant["provider"] = "manual"
	if res := request("sign-in/social", manualGrant, nil); res.Code != 404 || !strings.Contains(res.Body.String(), "ID_TOKEN_NOT_SUPPORTED") {
		t.Fatalf("a provider without a verifier answered %d %s", res.Code, res.Body)
	}
}

// OpenIDConnect refuses discovery that does not let it verify ID tokens: no
// signing keys or insecure ones, no or another issuer, or no token endpoint.
// No signing keys are fetched for a refused issuer.
func TestOpenIDConnectRefusesUnverifiableDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(base string, doc map[string]any)
	}{
		{"no jwks_uri", func(_ string, d map[string]any) { delete(d, "jwks_uri") }},
		{"insecure jwks_uri", func(_ string, d map[string]any) { d["jwks_uri"] = "http://keys.example/jwks" }},
		{"no issuer", func(_ string, d map[string]any) { delete(d, "issuer") }},
		{"another issuer", func(_ string, d map[string]any) { d["issuer"] = "https://other.example" }},
		{"no token endpoint", func(_ string, d map[string]any) { delete(d, "token_endpoint") }},
		{"no authorization endpoint", func(_ string, d map[string]any) { delete(d, "authorization_endpoint") }},
		{"insecure authorization endpoint", func(_ string, d map[string]any) { d["authorization_endpoint"] = "http://login.example/authorize" }},
	} {
		keys := 0
		var issuer *httptest.Server
		issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				doc := map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
				tc.edit(issuer.URL, doc)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(doc)
			case "/keys":
				keys++
			}
		}))
		if _, err := OpenIDConnect(context.Background(), issuer.URL, "client", "secret"); err == nil || keys != 0 {
			t.Fatalf("%s: OpenIDConnect returned %v after %d key requests", tc.name, err, keys)
		}
		issuer.Close()
	}
	// A discovery request that fails gives no provider; it is not retried
	// later.
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	if _, err := OpenIDConnect(context.Background(), failing.URL, "client", "secret"); err == nil {
		t.Fatal("OpenIDConnect accepted a discovery that answered 500")
	}
	failing.Close()
	if _, err := OpenIDConnect(context.Background(), failing.URL, "client", "secret"); err == nil {
		t.Fatal("OpenIDConnect accepted an unreachable issuer")
	}
}

// DiscoveryHeaders reach the discovery request and signing keys on the
// issuer's origin, never the token endpoint or keys elsewhere, while the
// provider's TokenHeaders reach its token request and not the keys; discovery
// follows no redirects, and an invalid header fails before any request. With
// DisableNonceBinding a browser sign-in sends no nonce and accepts an ID
// token without one, while a directly submitted token still needs its nonce.
func TestOpenIDConnectWithOptions(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := map[string]any{"keys": []any{map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}}
	var mu sync.Mutex
	seen := map[string][]string{}
	record := func(name string, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen[name] = append(seen[name], r.Header.Get("Epic-Client-ID"))
	}
	headersAt := func(name string) []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen[name]
		delete(seen, name)
		return out
	}
	otherKeys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record("other keys", r)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer otherKeys.Close()
	var issuer *httptest.Server
	keysURI, tokenHeader := "", ""
	tokenHeaderLeaked := false
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r.URL.Path, r)
		if r.URL.Path == "/keys" && r.Header.Get("X-Token") != "" {
			mu.Lock()
			tokenHeaderLeaked = true
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			jwksURI := issuer.URL + "/keys"
			if keysURI != "" {
				jwksURI = keysURI
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "jwks_uri": jwksURI, "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/moved/.well-known/openid-configuration":
			http.Redirect(w, r, issuer.URL+"/final/.well-known/openid-configuration", http.StatusFound)
		case "/final/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL + "/moved", "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(jwks)
		case "/token":
			mu.Lock()
			tokenHeader = r.Header.Get("X-Token")
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "id_token": signedClaims(t, key, issuer.URL, "subject", "", map[string]any{"email": "person@example.org", "email_verified": true})})
		}
	}))
	defer issuer.Close()
	headers := http.Header{"epic-client-id": {"epic"}}
	p, err := OpenIDConnectWithOptions(context.Background(), OpenIDConnectOptions{Issuer: issuer.URL, ClientID: "client", ClientSecret: "secret", DiscoveryHeaders: headers, DisableNonceBinding: true})
	if err != nil {
		t.Fatal(err)
	}
	p.TokenHeaders = http.Header{"X-Token": {"token-header"}}
	f := runBrowserFlow(t, "work", p)
	if to := f.callback.Header().Get("Location"); to != "/done" || f.authorize.Query().Has("nonce") {
		t.Fatal("the sign-in without nonce binding landed at", to, "after authorizing with", f.authorize.Query())
	}
	if got := headersAt("/.well-known/openid-configuration"); len(got) != 1 || got[0] != "epic" {
		t.Fatal("discovery sent", got)
	}
	if got := headersAt("/keys"); len(got) == 0 || got[0] != "epic" {
		t.Fatal("the same-origin keys request sent", got)
	}
	mu.Lock()
	leaked := tokenHeaderLeaked
	mu.Unlock()
	if leaked {
		// Discovery runs before a provider exists to carry TokenHeaders.
		t.Fatal("TokenHeaders reached the signing keys")
	}
	mu.Lock()
	gotToken := tokenHeader
	mu.Unlock()
	if got := headersAt("/token"); len(got) != 1 || got[0] != "" || gotToken != "token-header" {
		t.Fatal("the token request sent", got, gotToken)
	}
	direct := func(p auth.OAuthProvider, tokenNonce, nonce string) error {
		_, _, err := p.VerifyIDToken(context.Background(), signedClaims(t, key, issuer.URL, "subject", tokenNonce, map[string]any{"email": "person@example.org", "email_verified": true}), nonce)
		return err
	}
	if direct(p, "", "") == nil || direct(p, "n", "n") != nil {
		t.Fatal("a directly submitted token does not need its nonce")
	}

	bound, err := OpenIDConnect(context.Background(), issuer.URL, "client", "secret")
	if err != nil {
		t.Fatal(err)
	}
	f = runBrowserFlow(t, "work", bound)
	if to := f.callback.Header().Get("Location"); !strings.HasPrefix(to, "/oops?error=unable_to_get_user_info") || f.authorize.Query().Get("nonce") == "" {
		t.Fatal("a token without the nonce was accepted:", to)
	}
	if got := headersAt("/.well-known/openid-configuration"); len(got) != 1 || got[0] != "" {
		t.Fatal("discovery without headers sent", got)
	}

	keysURI = otherKeys.URL + "/keys"
	elsewhere, err := OpenIDConnectWithOptions(context.Background(), OpenIDConnectOptions{Issuer: issuer.URL, ClientID: "client", DiscoveryHeaders: headers})
	if err != nil {
		t.Fatal(err)
	}
	if direct(elsewhere, "n", "n") != nil {
		t.Fatal("keys on another origin could not verify a token")
	}
	if got := headersAt("other keys"); len(got) == 0 || got[0] != "" {
		t.Fatal("keys on another origin got", got)
	}
	keysURI = ""

	if _, err := OpenIDConnectWithOptions(context.Background(), OpenIDConnectOptions{Issuer: issuer.URL + "/moved", ClientID: "client", DiscoveryHeaders: headers}); err == nil {
		t.Fatal("discovery followed a redirect")
	}
	mu.Lock()
	seen = map[string][]string{}
	mu.Unlock()
	if _, err := OpenIDConnectWithOptions(context.Background(), OpenIDConnectOptions{Issuer: issuer.URL, ClientID: "client", DiscoveryHeaders: http.Header{"Bad Name": {"x"}}}); err == nil {
		t.Fatal("an invalid discovery header was accepted")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 0 {
		t.Fatal("a refused configuration still made requests:", seen)
	}
}

// A browser sign-in through a discovered provider refuses an ID token for
// another audience or issuer, with another nonce, signed by an unknown key,
// with an algorithm the discovery does not advertise or already expired:
// the callback lands on the error URL without a session. A valid token
// signs in.
func TestOpenIDConnectRefusesBadBrowserIDTokens(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}, {Key: &ec.PublicKey, KeyID: "ec", Algorithm: "ES256", Use: "sig"}}}
	var nonce string
	var mint func(issuer string) string
	var issuer *httptest.Server
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token",
				"jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(keys)
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": mint(issuer.URL)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuer.Close()
	sign := func(method jwt.SigningMethod, signer any, kid string, claims jwt.MapClaims) string {
		token := jwt.NewWithClaims(method, claims)
		token.Header["kid"] = kid
		raw, err := token.SignedString(signer)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	claims := func(iss string, edit func(jwt.MapClaims)) jwt.MapClaims {
		c := jwt.MapClaims{"iss": iss, "sub": "person", "aud": "client", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "nonce": nonce,
			"email": "person@example.org", "email_verified": true}
		if edit != nil {
			edit(c)
		}
		return c
	}
	for name, build := range map[string]func(iss string) string{
		"another audience": func(iss string) string {
			return sign(jwt.SigningMethodRS256, key, "test", claims(iss, func(c jwt.MapClaims) { c["aud"] = "other-client" }))
		},
		"another issuer": func(iss string) string {
			return sign(jwt.SigningMethodRS256, key, "test", claims("https://other.example", nil))
		},
		"another nonce": func(iss string) string {
			return sign(jwt.SigningMethodRS256, key, "test", claims(iss, func(c jwt.MapClaims) { c["nonce"] = "wrong" }))
		},
		"an unknown key":      func(iss string) string { return sign(jwt.SigningMethodRS256, stranger, "test", claims(iss, nil)) },
		"an unadvertised alg": func(iss string) string { return sign(jwt.SigningMethodES256, ec, "ec", claims(iss, nil)) },
		"an expired token": func(iss string) string {
			return sign(jwt.SigningMethodRS256, key, "test", claims(iss, func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }))
		},
	} {
		mint = build
		provider, err := OpenIDConnect(t.Context(), issuer.URL, "client", "secret")
		if err != nil {
			t.Fatal(err)
		}
		f := runBrowserFlowNonce(t, "oidc", provider, &nonce)
		if location := f.callback.Header().Get("Location"); f.callback.Code != 302 || !strings.HasPrefix(location, "/oops?error=unable_to_get_user_info") || len(sessionCookies(f.callback)) != 0 {
			t.Fatalf("an ID token with %s was not refused: %d %q", name, f.callback.Code, location)
		}
	}
	// Discovery without verification metadata gives no provider at startup,
	// where another runtime skips it and retries at request time
	// (documented difference).
	var partial *httptest.Server
	partial = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": partial.URL, "authorization_endpoint": partial.URL + "/authorize", "token_endpoint": partial.URL + "/token"})
	}))
	defer partial.Close()
	if _, err := OpenIDConnect(t.Context(), partial.URL, "client", "secret"); err == nil {
		t.Fatal("discovery without a key set gave a provider")
	}
	mint = func(iss string) string { return sign(jwt.SigningMethodRS256, key, "test", claims(iss, nil)) }
	provider, err := OpenIDConnect(t.Context(), issuer.URL, "client", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if user := signedInUser(t, runBrowserFlowNonce(t, "oidc", provider, &nonce)); user.Email != "person@example.org" {
		t.Fatal("a valid ID token did not sign in", user)
	}
}

// A discovered provider completes a verified ID token without an email from
// its UserInfo endpoint, whose subject must match; a custom GetUserInfo
// runs after verification and binds to the verified subject, in the
// browser flow and for a directly submitted ID token.
func TestOpenIDConnectUserInfo(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}}
	var nonce, bearer string
	var calls int
	var withEmail, advertise, failUserInfo, wrongNonce bool
	userInfo := map[string]any{}
	var issuer *httptest.Server
	idToken := func(n string) string {
		c := jwt.MapClaims{"iss": issuer.URL, "sub": "subject", "aud": "client", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "nonce": n}
		if withEmail {
			c["email"], c["email_verified"] = "token@example.org", true
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
		token.Header["kid"] = "test"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			doc := map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token",
				"jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
			if advertise {
				doc["userinfo_endpoint"] = issuer.URL + "/userinfo"
			}
			_ = json.NewEncoder(w).Encode(doc)
		case "/keys":
			_ = json.NewEncoder(w).Encode(keys)
		case "/token":
			n := nonce
			if wrongNonce {
				n = "another-nonce"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "provider-access", "token_type": "Bearer", "id_token": idToken(n)})
		case "/userinfo":
			calls++
			bearer = r.Header.Get("Authorization")
			if failUserInfo {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(userInfo)
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuer.Close()
	flow := func(get func(context.Context, *oauth2.Token, auth.OAuthProfile) (auth.OAuthProfile, error)) browserFlow {
		t.Helper()
		provider, err := OpenIDConnectWithOptions(t.Context(), OpenIDConnectOptions{Issuer: issuer.URL, ClientID: "client", ClientSecret: "secret", GetUserInfo: get})
		if err != nil {
			t.Fatal(err)
		}
		return runBrowserFlowNonce(t, "oidc", provider, &nonce)
	}
	refusedWith := func(f browserFlow, code string) bool {
		return strings.HasPrefix(f.callback.Header().Get("Location"), "/oops?error="+code) && len(sessionCookies(f.callback)) == 0
	}
	// UserInfo completes a token without an email.
	advertise, userInfo = true, map[string]any{"sub": "subject", "email": "info@example.org", "email_verified": true, "name": "Info Name"}
	f := flow(nil)
	if user := signedInUser(t, f); user.Email != "info@example.org" || !user.EmailVerified || user.Name != "Info Name" || bearer != "Bearer provider-access" || calls != 1 {
		t.Fatal("UserInfo did not complete the profile", user, bearer, calls)
	}
	// Another subject at UserInfo refuses the sign-in.
	userInfo = map[string]any{"sub": "other", "email": "info@example.org"}
	if f := flow(nil); !refusedWith(f, "unable_to_get_user_info") {
		t.Fatal("a UserInfo reply for another subject signed in", f.callback.Header().Get("Location"))
	}
	// Without an advertised endpoint the email is missing.
	advertise = false
	if f := flow(nil); !refusedWith(f, "email_not_found") {
		t.Fatal("a token without an email signed in", f.callback.Header().Get("Location"))
	}
	// A token with an email does not read UserInfo.
	advertise, withEmail, calls = true, true, 0
	if user := signedInUser(t, flow(nil)); user.Email != "token@example.org" || calls != 0 {
		t.Fatal("UserInfo was read for a token with an email", user, calls)
	}
	// A custom profile binds to the verified subject.
	custom := func(subject string) func(context.Context, *oauth2.Token, auth.OAuthProfile) (auth.OAuthProfile, error) {
		return func(_ context.Context, token *oauth2.Token, verified auth.OAuthProfile) (auth.OAuthProfile, error) {
			return auth.OAuthProfile{Subject: subject, Email: "custom@example.org", EmailVerified: true, Name: verified.Name + "custom"}, nil
		}
	}
	if f := flow(custom("other")); !refusedWith(f, "unable_to_get_user_info") {
		t.Fatal("a custom profile for another subject signed in", f.callback.Header().Get("Location"))
	}
	for _, subject := range []string{"", "subject"} {
		f := flow(custom(subject))
		user := signedInUser(t, f)
		accounts, err := f.store.ListUserAccounts(t.Context(), user.ID)
		if err != nil || user.Email != "custom@example.org" || user.Name != "custom" || len(accounts) != 1 || accounts[0].AccountID != "subject" {
			t.Fatal("a custom profile did not bind to the verified subject", subject, user, accounts, err)
		}
	}
	// GetUserInfo replaces the UserInfo read, so a failing endpoint does not
	// stop a token without an email.
	withEmail, failUserInfo, calls = false, true, 0
	if user := signedInUser(t, flow(custom(""))); user.Email != "custom@example.org" || calls != 0 {
		t.Fatal("UserInfo was read beside GetUserInfo", user, calls)
	}
	// A directly submitted ID token without an email has no email to sign in.
	failUserInfo = false
	var refusal map[string]any
	if code := flow(nil).call(t, "POST", "/sign-in/social", `{"provider":"oidc","idToken":{"token":"`+idToken("bare")+`","nonce":"bare"}}`, &refusal); code != 401 || refusal["code"] != "USER_EMAIL_NOT_FOUND" {
		t.Fatal("a direct ID token without an email signed in", code, refusal)
	}
	withEmail = true
	// The browser flow gives GetUserInfo the token response, and a directly
	// submitted ID token reaches it with only the token.
	var seen *oauth2.Token
	f = flow(func(_ context.Context, token *oauth2.Token, verified auth.OAuthProfile) (auth.OAuthProfile, error) {
		seen = token
		return verified, nil
	})
	if seen == nil || seen.AccessToken != "provider-access" || seen.Extra("id_token") == nil || seen.Extra("id_token") == "" {
		t.Fatal("the browser flow did not give GetUserInfo the token response", seen)
	}
	// A browser ID token that fails verification never reaches GetUserInfo.
	wrongNonce, seen = true, nil
	if refused := flow(func(_ context.Context, token *oauth2.Token, verified auth.OAuthProfile) (auth.OAuthProfile, error) {
		seen = token
		return verified, nil
	}); len(sessionCookies(refused.callback)) != 0 || seen != nil {
		t.Fatal("a browser ID token with another nonce reached GetUserInfo", refused.callback.Header().Get("Location"), seen)
	}
	wrongNonce = false
	// Without GetUserInfo, a directly submitted ID token's claims make the profile.
	var direct map[string]any
	if code := flow(nil).call(t, "POST", "/sign-in/social", `{"provider":"oidc","idToken":{"token":"`+idToken("claims")+`","nonce":"claims"}}`, &direct); code != 200 ||
		direct["user"].(map[string]any)["email"] != "token@example.org" {
		t.Fatal("a direct ID token's claims did not make the profile", code, direct)
	}
	// An ID token that fails verification never reaches GetUserInfo.
	seen = nil
	raw := idToken("direct-nonce")
	var out map[string]any
	if code := f.call(t, "POST", "/sign-in/social", `{"provider":"oidc","idToken":{"token":"`+raw+`","nonce":"other-nonce"}}`, &out); code == 200 || seen != nil {
		t.Fatal("an ID token with another nonce reached GetUserInfo", code, out, seen)
	}
	if code := f.call(t, "POST", "/sign-in/social", `{"provider":"oidc","idToken":{"token":"`+raw+`","nonce":"direct-nonce"}}`, &out); code != 200 || seen == nil || seen.AccessToken != "" || seen.Extra("id_token") != raw {
		t.Fatal("a direct ID token did not reach GetUserInfo with the token alone", code, out, seen)
	}
	// So does one submitted to link the signed-in account.
	seen, raw = nil, idToken("link-nonce")
	if code := f.call(t, "POST", "/link-social", `{"provider":"oidc","idToken":{"token":"`+raw+`","nonce":"link-nonce"}}`, &out); code != 200 || seen == nil || seen.AccessToken != "" || seen.Extra("id_token") != raw {
		t.Fatal("a linking ID token did not reach GetUserInfo with the token alone", code, out, seen)
	}
}
