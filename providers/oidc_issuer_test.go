package providers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// A discovered OpenID Connect provider keeps its issuer, and a callback
// whose iss parameter names another issuer goes to the error callback with
// issuer_mismatch before the code is exchanged (RFC 9207); a callback with
// the right issuer or none signs in.
func TestOpenIDConnectIssuerCheck(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer *httptest.Server
	var nonce string
	exchanged := 0
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
		case "/token":
			exchanged++
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": issuer.URL, "aud": "client", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "sub": "subject", "nonce": nonce, "email": "person@example.org", "email_verified": true, "name": "Person"})
			token.Header["kid"] = "test"
			raw, err := token.SignedString(key)
			if err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 3600, "id_token": raw})
		default:
			w.WriteHeader(404)
		}
	}))
	defer issuer.Close()
	p, err := OpenIDConnect(context.Background(), issuer.URL, "client", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if p.Issuer != issuer.URL {
		t.Fatalf("the discovered issuer is %q", p.Issuer)
	}
	p.CustomizeAuthorization = func(u *url.URL) { nonce = u.Query().Get("nonce") }
	host := newGenericHost(t, "work", p)
	for _, tc := range []struct{ iss, want string }{
		{"https://other.example", "/oops?error=issuer_mismatch"},
		{issuer.URL, "/done"},
		{"", "/done"},
	} {
		start := host.post("/sign-in/social", `{"provider":"work","callbackURL":"/done","errorCallbackURL":"/oops"}`, nil)
		authorize, err := url.Parse(start.Header().Get("Location"))
		if err != nil || start.Code != 200 {
			t.Fatal("the sign-in did not start:", start.Code, start.Body)
		}
		q := url.Values{"code": {"code"}, "state": {authorize.Query().Get("state")}}
		if tc.iss != "" {
			q.Set("iss", tc.iss)
		}
		req := httptest.NewRequest("GET", "https://app.example.org/api/auth/callback/work?"+q.Encode(), nil)
		for _, c := range start.Result().Cookies() {
			req.AddCookie(c)
		}
		res := httptest.NewRecorder()
		host.h.ServeHTTP(res, req)
		if got := res.Header().Get("Location"); got != tc.want {
			t.Errorf("a callback with iss %q went to %q, want %q", tc.iss, got, tc.want)
		}
	}
	if exchanged != 2 {
		t.Fatalf("the provider exchanged %d codes, want 2: a mismatched issuer's code was exchanged", exchanged)
	}
}

// A discovered OpenID Connect provider asks for openid when its configured
// scopes leave it out, as another runtime does, so the sign-in still gets
// an ID token; configured scopes that include it are sent as they are.
func TestOpenIDConnectRequiresOpenIDScope(t *testing.T) {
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
	for _, tc := range []struct {
		scopes []string
		want   string
	}{
		{[]string{"profile", "email"}, "openid profile email"},
		{[]string{"openid", "profile"}, "openid profile"},
		{nil, "openid"},
	} {
		p, err := OpenIDConnect(context.Background(), issuer.URL, "client", "secret")
		if err != nil {
			t.Fatal(err)
		}
		p.Config.Scopes = tc.scopes
		if q := startAuthorization(t, "work", p, nil).Query(); q.Get("scope") != tc.want || q.Get("state") == "" {
			t.Errorf("scopes %v authorized with %q, want %q", tc.scopes, q.Get("scope"), tc.want)
		}
	}
}
