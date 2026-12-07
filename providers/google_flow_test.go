package providers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	jose "github.com/go-jose/go-jose/v4"
)

// googleServer signs Google ID tokens with a test key, serves that key as
// Google's key set and answers Google's token endpoint.
type googleServer struct {
	t         *testing.T
	key       *rsa.PrivateKey
	jwks      []byte
	nonce     string
	claims    map[string]any
	scope     string
	exchanges []url.Values
}

func newGoogleServer(t *testing.T) *googleServer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Algorithm: "RS256", Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	return &googleServer{t: t, key: key, jwks: jwks, scope: "openid email profile",
		claims: map[string]any{"aud": "web-client", "email": "pat@company.com", "email_verified": true, "name": "Pat"}}
}

func (g *googleServer) token(nonce string) string {
	return signedClaims(g.t, g.key, "https://accounts.google.com", "google-sub", nonce, g.claims)
}

func (g *googleServer) client() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case "https://www.googleapis.com/oauth2/v3/certs":
			return textResponse(200, "application/json", string(g.jwks)), nil
		case "https://oauth2.googleapis.com/token":
			if err := r.ParseForm(); err != nil {
				g.t.Fatal(err)
			}
			g.exchanges = append(g.exchanges, r.PostForm)
			body, _ := json.Marshal(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 3600, "scope": g.scope, "id_token": g.token(g.nonce)})
			return textResponse(200, "application/json", string(body)), nil
		}
		g.t.Fatalf("unexpected Google request %s", r.URL)
		return nil, nil
	})}
}

// googleHost serves auth with the Google preset at base.
type googleHost struct {
	t     *testing.T
	h     *auth.Auth
	store *sqlite.Store
	base  string
}

func newGoogleHost(t *testing.T, base string, p auth.OAuthProvider) *googleHost {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	off := false
	h, err := auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: base, RateLimit: &off, SocialProviders: map[string]auth.OAuthProvider{"google": p}})
	if err != nil {
		t.Fatal(err)
	}
	return &googleHost{t: t, h: h, store: store, base: base}
}

func (g *googleHost) post(path, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", g.base+"/api/auth"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", g.base)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	res := httptest.NewRecorder()
	g.h.ServeHTTP(res, req)
	return res
}

// signIn starts at path with body, completes the callback, and returns the
// authorization URL and the callback answer.
func (g *googleHost) signIn(server *googleServer, path, body string, cookies []*http.Cookie) (*url.URL, *httptest.ResponseRecorder) {
	g.t.Helper()
	start := g.post(path, body, cookies)
	target, err := url.Parse(start.Header().Get("Location"))
	if start.Code != 200 || err != nil {
		var out map[string]any
		json.Unmarshal(start.Body.Bytes(), &out)
		if u, _ := out["url"].(string); u != "" {
			target, err = url.Parse(u)
		}
		if start.Code != 200 || err != nil || target == nil {
			g.t.Fatalf("start %d %s", start.Code, start.Body)
		}
	}
	server.nonce = target.Query().Get("nonce")
	callback := httptest.NewRequest("GET", g.base+"/api/auth/callback/google?"+url.Values{"code": {"google-code"}, "state": {target.Query().Get("state")}}.Encode(), nil)
	for _, c := range append(start.Result().Cookies(), cookies...) {
		callback.AddCookie(c)
	}
	done := httptest.NewRecorder()
	g.h.ServeHTTP(done, callback)
	return target, done
}

func sessionCookies(res *httptest.ResponseRecorder) []*http.Cookie {
	var out []*http.Cookie
	for _, c := range res.Result().Cookies() {
		if strings.HasSuffix(c.Name, "session_token") && c.MaxAge >= 0 {
			out = append(out, c)
		}
	}
	return out
}

// The Google preset sends a user to Google's authorization endpoint with
// the openid email profile scopes, a nonce and the callback route of the
// application's own base URL, exchanges the code there, verifies the ID
// token against Google's keys and signs the user in.
func TestGoogleBrowserSignIn(t *testing.T) {
	for _, base := range []string{"http://localhost:3000", "https://example.com"} {
		t.Run(base, func(t *testing.T) {
			server := newGoogleServer(t)
			host := newGoogleHost(t, base, GoogleWithOptions(GoogleOptions{ClientID: "web-client", ClientSecret: "secret", HTTPClient: server.client()}))
			target, done := host.signIn(server, "/sign-in/social", `{"provider":"google","callbackURL":"/done"}`, nil)
			q := target.Query()
			callback := base + "/api/auth/callback/google"
			if target.Host != "accounts.google.com" || target.Path != "/o/oauth2/auth" || q.Get("client_id") != "web-client" || !sameScopes(q.Get("scope"), "openid email profile") ||
				q.Get("redirect_uri") != callback || q.Get("response_type") != "code" || q.Get("nonce") == "" || q.Get("state") == "" {
				t.Fatal("the Google authorization request is wrong:", target)
			}
			if done.Code != 302 || len(server.exchanges) != 1 || server.exchanges[0].Get("redirect_uri") != callback || server.exchanges[0].Get("code") != "google-code" {
				t.Fatal("the Google code exchange is wrong:", done.Code, server.exchanges)
			}
			req := httptest.NewRequest("GET", base+"/api/auth/get-session", nil)
			for _, c := range sessionCookies(done) {
				req.AddCookie(c)
			}
			res := httptest.NewRecorder()
			host.h.ServeHTTP(res, req)
			var session auth.SessionResult
			if json.Unmarshal(res.Body.Bytes(), &session) != nil || session.User.Email != "pat@company.com" || !session.User.EmailVerified || session.User.Name != "Pat" {
				t.Fatal("the Google sign-in did not sign the user in:", res.Body.String())
			}
		})
	}
}

// A hosted domain is sent as hd and enforced on the returned ID token, in
// the browser flow and on a directly submitted ID token.
func TestGoogleHostedDomain(t *testing.T) {
	server := newGoogleServer(t)
	host := newGoogleHost(t, "https://app.example.org", GoogleWithOptions(GoogleOptions{ClientID: "web-client", ClientSecret: "secret", HostedDomain: "company.com", HTTPClient: server.client()}))
	server.claims["hd"] = "company.com"
	target, done := host.signIn(server, "/sign-in/social", `{"provider":"google","callbackURL":"/done","errorCallbackURL":"/oops"}`, nil)
	if target.Query().Get("hd") != "company.com" || done.Code != 302 || len(sessionCookies(done)) == 0 {
		t.Fatal("a Workspace account of the hosted domain was not signed in:", target, done.Code, done.Header().Get("Location"))
	}
	for name, hd := range map[string]any{"another domain": "other.com", "a consumer account": nil} {
		if hd == nil {
			delete(server.claims, "hd")
		} else {
			server.claims["hd"] = hd
		}
		_, done := host.signIn(server, "/sign-in/social", `{"provider":"google","callbackURL":"/done","errorCallbackURL":"/oops"}`, nil)
		if location := done.Header().Get("Location"); len(sessionCookies(done)) != 0 || !strings.HasPrefix(location, "/oops?") || !strings.Contains(location, "error=unable_to_get_user_info") {
			t.Error("the hosted domain admitted", name, done.Code, done.Header().Get("Location"))
		}
		raw, _ := json.Marshal(map[string]any{"provider": "google", "idToken": map[string]any{"token": server.token("direct-nonce"), "nonce": "direct-nonce"}})
		if res := host.post("/sign-in/social", string(raw), nil); res.Code == 200 {
			t.Error("a direct ID token outside the hosted domain signed in:", name)
		}
	}
	server.claims["hd"] = "company.com"
	raw, _ := json.Marshal(map[string]any{"provider": "google", "idToken": map[string]any{"token": server.token("direct-nonce"), "nonce": "direct-nonce"}})
	if res := host.post("/sign-in/social", string(raw), nil); res.Code != 200 || len(sessionCookies(res)) == 0 {
		t.Fatal("a direct ID token of the hosted domain was refused:", res.Code, res.Body.String())
	}
	// A call can also ask for hd through additionalParams.
	if q := startAuthorization(t, "google", Google("client", "secret"), map[string]any{"additionalParams": map[string]any{"hd": "example.com"}}).Query(); q.Get("hd") != "example.com" {
		t.Fatal("additionalParams did not send hd:", q)
	}
}

// A Google ID token submitted to sign-in/social is verified against
// Google's published keys, needs its nonce, and signs in without a redirect.
func TestGoogleDirectIDToken(t *testing.T) {
	server := newGoogleServer(t)
	host := newGoogleHost(t, "https://app.example.org", GoogleWithOptions(GoogleOptions{ClientID: "web-client", ClientSecret: "secret", HTTPClient: server.client()}))
	raw, _ := json.Marshal(map[string]any{"provider": "google", "idToken": map[string]any{"token": server.token("n-1"), "nonce": "n-1", "accessToken": "access"}})
	res := host.post("/sign-in/social", string(raw), nil)
	var out map[string]any
	json.Unmarshal(res.Body.Bytes(), &out)
	if res.Code != 200 || out["redirect"] != false || res.Header().Get("Location") != "" || len(sessionCookies(res)) == 0 {
		t.Fatal("a Google ID token did not sign in directly:", res.Code, res.Body.String())
	}
	for name, body := range map[string]map[string]any{
		"a wrong nonce":    {"token": server.token("n-1"), "nonce": "n-2"},
		"a missing nonce":  {"token": server.token("n-1")},
		"another key":      {"token": signedClaims(t, mustKey(t), "https://accounts.google.com", "google-sub", "n-1", server.claims), "nonce": "n-1"},
		"another audience": {"token": signedClaims(t, server.key, "https://accounts.google.com", "google-sub", "n-1", map[string]any{"aud": "other", "email": "pat@company.com"}), "nonce": "n-1"},
	} {
		raw, _ := json.Marshal(map[string]any{"provider": "google", "idToken": body})
		if res := host.post("/sign-in/social", string(raw), nil); res.Code == 200 {
			t.Error("a Google ID token with", name, "signed in")
		}
	}
}

func mustKey(t *testing.T) *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A signed-in user who already linked Google links it again with more
// scopes: the authorization asks for them on top of the defaults, and the
// account records the granted scopes.
func TestGoogleLinkAdditionalScopes(t *testing.T) {
	server := newGoogleServer(t)
	host := newGoogleHost(t, "https://app.example.org", GoogleWithOptions(GoogleOptions{ClientID: "web-client", ClientSecret: "secret", HTTPClient: server.client()}))
	_, done := host.signIn(server, "/sign-in/social", `{"provider":"google","callbackURL":"/done"}`, nil)
	cookies := sessionCookies(done)
	if len(cookies) == 0 {
		t.Fatal("no session")
	}
	const drive = "https://www.googleapis.com/auth/drive.file"
	server.scope = "openid email profile " + drive
	target, linked := host.signIn(server, "/link-social", `{"provider":"google","scopes":["`+drive+`"],"callbackURL":"/done"}`, cookies)
	if scope := target.Query().Get("scope"); !sameScopes(scope, "openid email profile "+drive) || linked.Code != 302 || strings.Contains(linked.Header().Get("Location"), "error") {
		t.Fatal("linking did not ask for the added scope:", scope, linked.Code, linked.Header().Get("Location"))
	}
	var session auth.SessionResult
	req := httptest.NewRequest("GET", host.base+"/api/auth/get-session", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	res := httptest.NewRecorder()
	host.h.ServeHTTP(res, req)
	json.Unmarshal(res.Body.Bytes(), &session)
	accounts, err := host.store.ListUserAccounts(t.Context(), session.User.ID)
	if err != nil || len(accounts) != 1 || !slices.Contains(accounts[0].Scopes, drive) {
		t.Fatalf("the linked account did not record the added scope: %+v %v", accounts, err)
	}
}

// sameScopes compares space-separated scopes as sets.
func sameScopes(got, want string) bool {
	a, b := strings.Fields(got), strings.Fields(want)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// HostedDomain is enforced whatever key the provider is registered under,
// and "*" admits any Workspace domain but no consumer account.
func TestGoogleHostedDomainUnderAnyKey(t *testing.T) {
	for _, tc := range []struct {
		key, want string
		hd        any
		admitted  bool
	}{
		{"workspace", "company.com", "company.com", true},
		{"workspace", "company.com", nil, false},
		{"workspace", "company.com", "other.com", false},
		{"google", "*", "any-workspace.com", true},
		{"google", "*", nil, false},
	} {
		server := newGoogleServer(t)
		if tc.hd == nil {
			delete(server.claims, "hd")
		} else {
			server.claims["hd"] = tc.hd
		}
		p := GoogleWithOptions(GoogleOptions{ClientID: "web-client", ClientSecret: "secret", HostedDomain: tc.want, HTTPClient: server.client()})
		p.GetAccountFields = func(context.Context, auth.OAuthAccountFieldInput) (map[string]any, error) {
			if !tc.admitted {
				t.Errorf("key %s with HostedDomain %s mapped the account fields of hd %v", tc.key, tc.want, tc.hd)
			}
			return nil, nil
		}
		sent := ""
		p.CustomizeAuthorization = func(u *url.URL) { server.nonce, sent = u.Query().Get("nonce"), u.Query().Get("hd") }
		host := newGenericHost(t, tc.key, p)
		done := host.signIn(tc.key, "/sign-in/social", `{"provider":"`+tc.key+`","callbackURL":"/done","errorCallbackURL":"/oops"}`, nil)
		if sent != tc.want {
			t.Errorf("key %s with HostedDomain %s sent hd=%q", tc.key, tc.want, sent)
		}
		if admitted := done.Header().Get("Location") == "/done"; admitted != tc.admitted {
			t.Errorf("key %s with HostedDomain %s and hd %v: the browser went to %q", tc.key, tc.want, tc.hd, done.Header().Get("Location"))
		} else if !admitted && done.Header().Get("Location") != "/oops?error=unable_to_get_user_info" {
			t.Errorf("key %s refused hd %v with %q", tc.key, tc.hd, done.Header().Get("Location"))
		}
		raw, _ := json.Marshal(map[string]any{"provider": tc.key, "idToken": map[string]any{"token": server.token("direct"), "nonce": "direct"}})
		res := host.post("/sign-in/social", string(raw), nil)
		if tc.admitted && res.Code != 200 || !tc.admitted && (res.Code != 401 || !strings.Contains(res.Body.String(), `"INVALID_TOKEN"`)) {
			t.Errorf("key %s with HostedDomain %s and hd %v: a direct ID token answered %d %s", tc.key, tc.want, tc.hd, res.Code, res.Body)
		}
	}
}
