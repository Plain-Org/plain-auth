package providers

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func TestNamedIssuerFlows(t *testing.T) {
	data, err := os.ReadFile("testdata/issuers.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures map[string]struct {
		Authorization, Token, Scope, Claims string
		PKCE                                bool
		Input                               map[string]any
		Expected                            auth.OAuthProfile
	}
	if err = json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range fixtures {
		t.Run(name, func(t *testing.T) {
			p, err := New(name, "client", "secret")
			issuer := map[string]string{"twitch": twitchIssuer, "paybin": "https://idp.paybin.io", "cognito": "https://cognito-idp.us-east-2.amazonaws.com/us-east-2_abcdef"}[name]
			if name == "cognito" {
				p, err = Cognito("client", "secret", CognitoOptions{Domain: "auth.fixture.example.org", Region: "us-east-2", UserPoolID: "us-east-2_abcdef"})
			}
			if err != nil {
				t.Fatal(err)
			}
			var nonce, challenge, exchangeRedirect string
			tokenCalls, keyCalls, refreshes := 0, 0, 0
			audience := "client"
			p.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var body any
				switch r.URL.String() {
				case f.Token:
					if err := r.ParseForm(); err != nil || r.Form.Get("client_id") != "client" || r.Form.Get("client_secret") != "secret" {
						t.Fatal("issuer token request")
					}
					if r.Form.Get("grant_type") == "refresh_token" {
						refreshes++
						if r.Form.Get("refresh_token") != "refresh-1" {
							t.Fatal("the refresh grant sent", r.Form)
						}
						body = map[string]any{"access_token": "access-2", "refresh_token": "refresh-2", "token_type": "bearer", "expires_in": 3600}
						break
					}
					tokenCalls++
					if r.Form.Get("code") != "issuer-code" {
						t.Fatal("issuer token exchange")
					}
					if f.PKCE && oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != challenge {
						t.Fatal("issuer PKCE")
					}
					exchangeRedirect = r.Form.Get("redirect_uri")
					claims := map[string]any{"aud": audience}
					for k, v := range f.Input {
						claims[k] = v
					}
					raw := signedClaims(t, key, issuer, f.Expected.Subject, nonce, claims)
					body = map[string]any{"access_token": "access", "refresh_token": "refresh-1", "expires_in": 3600, "token_type": "bearer", "id_token": raw}
				case "https://idp.paybin.io/.well-known/openid-configuration":
					body = map[string]any{"issuer": issuer, "authorization_endpoint": f.Authorization, "token_endpoint": f.Token, "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
				case issuer + "/keys", issuer + "/.well-known/jwks.json":
					keyCalls++
					body = map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}}
				case "https://auth.fixture.example.org/oauth2/userinfo":
					if r.Header.Get("Authorization") != "Bearer cognito-only" {
						t.Fatal("missing Cognito bearer")
					}
					body = map[string]any{"sub": "fixture-sub", "email": "person@example.org", "username": "user", "email_verified": "true"}
				default:
					t.Fatalf("unexpected issuer endpoint %s", r.URL)
				}
				data, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(data))}, nil
			})}
			store, err := sqlite.Open(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			const base = "https://app.example.org"
			off := false
			h, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("s", 32), Store: store, RateLimit: &off, SocialProviders: map[string]auth.OAuthProvider{name: p}})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", base+"/api/auth/sign-in/social", strings.NewReader(`{"provider":"`+name+`"}`))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", base)
			res := httptest.NewRecorder()
			h.ServeHTTP(res, r)
			loc, err := url.Parse(res.Header().Get("Location"))
			if err != nil || res.Code != 200 {
				t.Fatalf("sign-in %d %v", res.Code, err)
			}
			q := loc.Query()
			if name == "cognito" && strings.Contains(loc.RawQuery, "+") {
				t.Fatal("Cognito scope encoding")
			}
			loc.RawQuery = ""
			nonce, challenge = q.Get("nonce"), q.Get("code_challenge")
			if loc.String() != f.Authorization || q.Get("scope") != f.Scope || q.Get("claims") != f.Claims || nonce == "" || (challenge != "") != f.PKCE {
				t.Fatalf("authorization %v", q)
			}
			callback := base + "/api/auth/callback/" + name
			if q.Get("client_id") != "client" || q.Get("redirect_uri") != callback {
				t.Fatalf("the %s authorization names client %q and callback %q", name, q.Get("client_id"), q.Get("redirect_uri"))
			}
			r = httptest.NewRequest("GET", base+"/api/auth/callback/"+name+"?code=issuer-code&state="+q.Get("state"), nil)
			for _, cookie := range res.Result().Cookies() {
				r.AddCookie(cookie)
			}
			res = httptest.NewRecorder()
			h.ServeHTTP(res, r)
			if res.Code != 302 || tokenCalls != 1 || keyCalls != 1 {
				t.Fatalf("callback %d %s (requests %d,%d)", res.Code, res.Body, tokenCalls, keyCalls)
			}
			if exchangeRedirect != callback {
				t.Fatalf("the %s code exchange sent redirect_uri %q", name, exchangeRedirect)
			}
			sessionCookies := res.Result().Cookies()
			r = httptest.NewRequest("GET", base+"/api/auth/get-session", nil)
			for _, cookie := range res.Result().Cookies() {
				r.AddCookie(cookie)
			}
			res = httptest.NewRecorder()
			h.ServeHTTP(res, r)
			var actual auth.SessionResult
			if err := json.Unmarshal(res.Body.Bytes(), &actual); err != nil {
				t.Fatal(err)
			}
			want := f.Expected
			if actual.User.Name != want.Name || actual.User.Email != want.Email || actual.User.EmailVerified != want.EmailVerified || !reflect.DeepEqual(actual.User.Image, want.Image) {
				t.Errorf("user: %#v, want %#v", actual.User, want)
			}
			// The account is keyed by the ID token's subject.
			accounts, err := store.ListUserAccounts(context.Background(), actual.User.ID)
			if err != nil || len(accounts) != 1 || accounts[0].AccountID != want.Subject || accounts[0].ProviderID != name {
				t.Fatalf("the %s account is %+v, %v", name, accounts, err)
			}
			// A refresh sends the refresh grant with the client's credentials
			// to the issuer's token endpoint and returns the new access token.
			r = httptest.NewRequest("POST", base+"/api/auth/refresh-token", strings.NewReader(`{"accountId":"`+accounts[0].ID+`"}`))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", base)
			for _, cookie := range sessionCookies {
				r.AddCookie(cookie)
			}
			res = httptest.NewRecorder()
			h.ServeHTTP(res, r)
			var refreshed map[string]any
			json.Unmarshal(res.Body.Bytes(), &refreshed)
			if res.Code != 200 || refreshes != 1 || refreshed["accessToken"] != "access-2" {
				t.Fatalf("the %s refresh answered %d %s after %d grants", name, res.Code, res.Body, refreshes)
			}
			// A token for another client is refused at the callback.
			audience = "another-client"
			r = httptest.NewRequest("POST", base+"/api/auth/sign-in/social", strings.NewReader(`{"provider":"`+name+`","errorCallbackURL":"/oops"}`))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", base)
			res = httptest.NewRecorder()
			h.ServeHTTP(res, r)
			loc, _ = url.Parse(res.Header().Get("Location"))
			nonce, challenge = loc.Query().Get("nonce"), loc.Query().Get("code_challenge")
			r = httptest.NewRequest("GET", base+"/api/auth/callback/"+name+"?code=issuer-code&state="+loc.Query().Get("state"), nil)
			for _, cookie := range res.Result().Cookies() {
				r.AddCookie(cookie)
			}
			res = httptest.NewRecorder()
			h.ServeHTTP(res, r)
			if location := res.Header().Get("Location"); res.Code != 302 || !strings.HasPrefix(location, "/oops?error=") {
				t.Fatalf("a %s token for another client was accepted: %d %s", name, res.Code, location)
			}
			for _, c := range res.Result().Cookies() {
				if strings.HasSuffix(c.Name, "session_token") && c.MaxAge >= 0 && c.Value != "" {
					t.Fatalf("a %s token for another client started a session", name)
				}
			}
			audience = "client"
			// Only Cognito verifies a directly submitted ID token.
			direct := func(aud, iss string) *httptest.ResponseRecorder {
				claims := map[string]any{"aud": aud}
				for k, v := range f.Input {
					claims[k] = v
				}
				raw, _ := json.Marshal(map[string]any{"provider": name, "idToken": map[string]any{"token": signedClaims(t, key, iss, want.Subject, "direct-nonce", claims), "nonce": "direct-nonce"}})
				r := httptest.NewRequest("POST", base+"/api/auth/sign-in/social", bytes.NewReader(raw))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", base)
				res := httptest.NewRecorder()
				h.ServeHTTP(res, r)
				return res
			}
			if name == "cognito" {
				if res := direct("client", issuer); res.Code != 200 {
					t.Fatalf("a Cognito user-pool ID token was refused: %d %s", res.Code, res.Body)
				}
				for label, res := range map[string]*httptest.ResponseRecorder{"another audience": direct("another-client", issuer), "another issuer": direct("client", "https://cognito-idp.us-east-2.amazonaws.com/us-east-2_other")} {
					if res.Code != 401 || !strings.Contains(res.Body.String(), "INVALID_TOKEN") {
						t.Fatalf("a Cognito ID token from %s answered %d %s", label, res.Code, res.Body)
					}
				}
			} else if res := direct("client", issuer); !strings.Contains(res.Body.String(), "ID_TOKEN_NOT_SUPPORTED") {
				t.Fatalf("%s verified a directly submitted ID token: %d %s", name, res.Code, res.Body)
			}
			if name == "cognito" {
				ctx := context.WithValue(context.Background(), oauth2.HTTPClient, p.HTTPClient)
				got, err := p.Resolve(ctx, &oauth2.Token{AccessToken: "cognito-only"}, "")
				if err != nil || !got.EmailVerified || got.Name != "user" || got.Subject != "fixture-sub" {
					t.Fatalf("Cognito userinfo: %#v %v", got, err)
				}
			}
		})
	}
}

// Paybin takes a custom HTTPS issuer and its scopes, and Twitch sends a
// claims request set as a JSON value.
func TestIssuerPresetOptions(t *testing.T) {
	paybin, err := Paybin("client", "secret", "")
	if err != nil {
		t.Fatal(err)
	}
	paybin.Config.Scopes = append(paybin.Config.Scopes, "transactions")
	if q := startAuthorization(t, "paybin", paybin, nil).Query(); !sameScopes(q.Get("scope"), "openid email profile transactions") || q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatal("Paybin did not ask for the added scope:", q)
	}
	custom, err := Paybin("client", "secret", "https://idp.example.org/")
	if err != nil {
		t.Fatal(err)
	}
	if target := startAuthorization(t, "paybin", custom, nil); target.Host != "idp.example.org" || target.Path != "/oauth2/authorize" {
		t.Fatal("Paybin did not use the custom issuer:", target)
	}
	if custom.Config.Endpoint.TokenURL != "https://idp.example.org/oauth2/token" {
		t.Fatal("Paybin exchanges at", custom.Config.Endpoint.TokenURL)
	}
	for _, bad := range []string{"http://idp.example.org", "https://idp.example.org/?tenant=1", "https://idp.example.org/#x"} {
		if _, err := Paybin("client", "secret", bad); err == nil {
			t.Error("Paybin accepted the issuer", bad)
		}
	}
	twitch := Twitch("client", "secret")
	const claims = `{"id_token":{"email":null,"email_verified":null}}`
	twitch.AuthorizationParams.Set("claims", claims)
	if q := startAuthorization(t, "twitch", twitch, nil).Query(); q.Get("claims") != claims {
		t.Fatal("Twitch did not send the configured claims:", q.Get("claims"))
	}
}

// With AdditionalClientIDs a directly submitted Cognito ID token may name
// any of the pool's app clients as its audience, while the code exchange
// keeps the client ID; a token for another client is refused.
func TestCognitoAdditionalClientIDs(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://cognito-idp.us-east-2.amazonaws.com/us-east-2_abcdef"
	p, err := cognito("web-client", "secret", CognitoOptions{Domain: "auth.fixture.example.org", Region: "us-east-2", UserPoolID: "us-east-2_abcdef", AdditionalClientIDs: []string{"ios-client", ""}}, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Config.ClientID != "web-client" {
		t.Fatal("the code exchange uses", p.Config.ClientID)
	}
	host := newGenericHost(t, "cognito", p)
	for aud, want := range map[string]int{"web-client": 200, "ios-client": 200, "other-client": 401, "": 401} {
		token := signedClaims(t, key, issuer, "sub-"+aud, "n", map[string]any{"aud": aud, "email": "user-" + aud + "@example.org", "email_verified": "true"})
		if res := host.post("/sign-in/social", `{"provider":"cognito","idToken":{"token":"`+token+`","nonce":"n"}}`, nil); res.Code != want {
			t.Errorf("a Cognito ID token for audience %q answered %d %s", aud, res.Code, res.Body)
		}
	}
}

// A Paybin provider at a custom issuer discovers that issuer's signing keys,
// exchanges the code at its token endpoint and verifies the ID token it
// issued; a token from the public issuer is refused.
func TestPaybinCustomIssuerSignIn(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://idp.example.org"
	for _, tc := range []struct{ tokenIssuer, want string }{{issuer, "/done"}, {"https://idp.paybin.io", "/oops?error=unable_to_get_user_info"}} {
		p, err := Paybin("client", "secret", issuer+"/")
		if err != nil {
			t.Fatal(err)
		}
		var nonce string
		p.CustomizeAuthorization = func(u *url.URL) { nonce = u.Query().Get("nonce") }
		p.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body any
			switch r.URL.String() {
			case issuer + "/.well-known/openid-configuration":
				body = map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/oauth2/authorize", "token_endpoint": issuer + "/oauth2/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
			case issuer + "/keys":
				body = map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}}
			case issuer + "/oauth2/token":
				raw := signedClaims(t, key, tc.tokenIssuer, "pay-1", nonce, map[string]any{"email": "payer@example.org", "email_verified": true, "name": "Payer"})
				body = map[string]any{"access_token": "access", "token_type": "bearer", "expires_in": 3600, "id_token": raw}
			default:
				t.Fatalf("unexpected Paybin request %s", r.URL)
			}
			data, _ := json.Marshal(body)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(data))}, nil
		})}
		f := runBrowserFlow(t, "paybin", p)
		if got := f.callback.Header().Get("Location"); got != tc.want {
			t.Fatalf("a token from %s went to %q, want %q", tc.tokenIssuer, got, tc.want)
		}
	}
}
