package sqlstore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// Authorization checks only the redirect's HTTPS policy before the
// registered match, as another runtime does, so a stored HTTPS loopback or
// path-less custom-scheme callback works. ValidateRedirectURI runs only for
// a callback whose syntax is safe and fails closed.
func TestAuthorizeRedirectTransport(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			s, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"oauth-provider"}, schema.Options{})
			must(err)
			t.Cleanup(func() { s.Close() })
			write := func(q string, args ...any) {
				t.Helper()
				_, err := s.db.ExecContext(ctx, s.bind(q), args...)
				must(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			write(`INSERT INTO "user" ("id","name","email","emailVerified","createdAt","updatedAt") VALUES ('owner','Owner','owner@example.test',?,?,?)`, true, s.date(now), s.date(now))
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('sid','owner','browser',?,?,?)`, s.date(now), s.date(now), s.date(now.Add(time.Hour)))
			for _, c := range []struct{ id, app, uri string }{
				{"web-local", "web", "https://localhost/cb"}, {"native-custom", "native", "myapp:callback"},
				{"web-http", "web", "http://localhost:3000/cb"}, {"native-loop", "native", "http://127.0.0.1/cb"},
				{"web-intranet", "web", "http://intranet.example/cb"}, {"web-hook", "web", "https://app.example/cb"},
				{"web-user", "web", "https://user@app.example/cb"},
			} {
				write(`INSERT INTO "oauthClient" ("id","clientId","applicationType","redirectUris","scopes","tokenEndpointAuthMethod","skipConsent") VALUES (?,?,?,?,?,'none',?)`, c.id, c.id, c.app, `["`+c.uri+`"]`, `["reports"]`, true)
			}
			var hook func(string) (bool, error)
			var hooked []string
			const base = "https://issuer.example.test"
			host := func(withHook bool) *auth.Auth {
				t.Helper()
				opts := op.Options{Scopes: []string{"reports"}, Registration: op.RegistrationOptions{AllowHTTPRedirect: func(u *url.URL) bool { return u.Hostname() == "localhost" }}}
				if withHook {
					opts.Authorization.ValidateRedirectURI = func(_ context.Context, uri string, _ []string, _ bool) (bool, error) {
						hooked = append(hooked, uri)
						return hook(uri)
					}
				}
				p, err := op.New(opts)
				must(err)
				off := false
				h, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("t", 40), Plugins: []auth.Plugin{p}, Store: s, RateLimit: &off})
				must(err)
				return h
			}
			plain, checked := host(false), host(true)
			sum := sha256.Sum256([]byte(strings.Repeat("v", 64)))
			authorize := func(h *auth.Auth, client, uri string) *url.URL {
				t.Helper()
				q := url.Values{"client_id": {client}, "response_type": {"code"}, "redirect_uri": {uri}, "prompt": {"none"}, "state": {"saved"},
					"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
				req := httptest.NewRequest("GET", base+"/api/auth/oauth2/authorize?"+q.Encode(), nil)
				req.AddCookie(h.SessionCookie("browser", true))
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				u, err := url.Parse(out.Header().Get("Location"))
				must(err)
				if out.Code != 302 {
					t.Fatal("authorization did not redirect", client, uri, out.Code, out.Body.String())
				}
				return u
			}
			issued := func(u *url.URL, uri string) bool {
				return strings.HasPrefix(u.String(), uri+"?") && u.Query().Get("code") != "" && u.Query().Get("state") == "saved"
			}
			refused := func(u *url.URL, code, description string) bool {
				return u.Host == "issuer.example.test" && u.Path == "/api/auth/error" && u.Query().Get("error") == code &&
					(description == "" || u.Query().Get("error_description") == description)
			}
			const insecure = "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)"
			for _, tc := range []struct{ client, uri string }{
				{"web-local", "https://localhost/cb"}, {"native-custom", "myapp:callback"},
				{"web-http", "http://localhost:3000/cb"}, {"native-loop", "http://127.0.0.1:5555/cb"},
			} {
				if u := authorize(plain, tc.client, tc.uri); !issued(u, tc.uri) {
					t.Fatal("a registered callback did not receive a code", tc.client, tc.uri, u)
				}
			}
			if u := authorize(plain, "web-http", "http://localhost:3001/cb"); !refused(u, "invalid_redirect", "") {
				t.Fatal("a web client's callback matched another port", u)
			}
			if u := authorize(plain, "native-loop", "http://localhost:5555/cb"); !refused(u, "invalid_redirect", "") {
				t.Fatal("a native loopback callback matched another loopback host name", u)
			}
			if u := authorize(plain, "web-intranet", "http://intranet.example/cb"); !refused(u, "invalid_request", insecure) {
				t.Fatal("an HTTP callback on a public host passed the transport check", u)
			}
			// The hook decides for a safe callback, never for an insecure or
			// malformed one, and an error fails closed.
			hook = func(string) (bool, error) { return true, nil }
			for _, uri := range []string{"https://127.0.0.1/cb", "myapp:callback"} {
				if u := authorize(checked, "web-hook", uri); !issued(u, uri) {
					t.Fatal("a callback the hook accepted did not receive a code", uri, u)
				}
			}
			hooked = nil
			if u := authorize(checked, "web-hook", "http://intranet.example/cb"); !refused(u, "invalid_request", insecure) || len(hooked) != 0 {
				t.Fatal("the hook overrode the HTTPS policy", u, hooked)
			}
			// A fragment, a script scheme or a URI that does not parse fails
			// the syntax check first; credentials never reach the hook.
			for _, tc := range []struct{ uri, code, description string }{
				{"https://app.example/cb#part", "invalid_request", "redirect_uri: Redirect URI must not contain a fragment component"},
				{"javascript:alert(1)", "invalid_request", "redirect_uri: URL cannot use javascript:, data:, or vbscript: scheme"},
				{"relative/cb", "invalid_request", "redirect_uri: Invalid URL"}, {"", "invalid_request", "redirect_uri: Invalid URL"},
				{"https://user@app.example/cb", "invalid_redirect", "invalid redirect uri"},
			} {
				if u := authorize(checked, "web-hook", tc.uri); !refused(u, tc.code, tc.description) || len(hooked) != 0 {
					t.Fatal("the hook judged an unsafe callback", tc.uri, u, hooked)
				}
			}
			// A callback stored with credentials never matches.
			if u := authorize(plain, "web-user", "https://user@app.example/cb"); !refused(u, "invalid_redirect", "invalid redirect uri") {
				t.Fatal("a stored callback with credentials matched", u)
			}
			// The hook's answer replaces the registered match.
			hook = func(string) (bool, error) { return false, nil }
			if u := authorize(checked, "web-hook", "https://app.example/cb"); !refused(u, "invalid_redirect", "") || len(hooked) != 1 {
				t.Fatal("the hook could not refuse a registered callback", u, hooked)
			}
			hook = func(string) (bool, error) { return true, errors.New("lookup failed") }
			if u := authorize(checked, "web-hook", "https://app.example/cb"); !refused(u, "invalid_redirect", "") || len(hooked) != 2 {
				t.Fatal("a failing hook did not fail closed", u, hooked)
			}
			// Later errors go to a callback only the hook accepted.
			hook = func(string) (bool, error) { return true, nil }
			q := url.Values{"client_id": {"web-hook"}, "response_type": {"code"}, "redirect_uri": {"https://preview.app.example/cb"}, "scope": {"write"}, "state": {"saved"},
				"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
			req := httptest.NewRequest("GET", base+"/api/auth/oauth2/authorize?"+q.Encode(), nil)
			req.AddCookie(checked.SessionCookie("browser", true))
			out := httptest.NewRecorder()
			checked.ServeHTTP(out, req)
			if u, err := url.Parse(out.Header().Get("Location")); err != nil || u.Host != "preview.app.example" || u.Query().Get("error") != "invalid_scope" || u.Query().Get("state") != "saved" || u.Query().Get("iss") != base+"/api/auth" {
				t.Fatal("a later error did not reach the callback the hook accepted", out.Code, out.Header().Get("Location"))
			}
		})
	}
}

// A callback accepted only by ValidateRedirectURI keeps the pairwise sector
// of the client's first registered URI, so the ID token carries the same
// subject, and dynamic registration never consults the hook.
func TestHookAcceptedRedirectKeepsPairwiseSector(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			s, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"oauth-provider", "jwt"}, schema.Options{})
			must(err)
			t.Cleanup(func() { s.Close() })
			write := func(q string, args ...any) {
				t.Helper()
				_, err := s.db.ExecContext(ctx, s.bind(q), args...)
				must(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			write(`INSERT INTO "user" ("id","name","email","emailVerified","createdAt","updatedAt") VALUES ('owner','Owner','owner@example.test',?,?,?)`, true, s.date(now), s.date(now))
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('sid','owner','browser',?,?,?)`, s.date(now), s.date(now), s.date(now.Add(time.Hour)))
			write(`INSERT INTO "oauthClient" ("id","clientId","applicationType","redirectUris","scopes","tokenEndpointAuthMethod","skipConsent","subjectType") VALUES ('paired','paired','web',?,?,'none',?,'pairwise')`,
				`["https://app.example/cb"]`, `["openid"]`, true)
			calls := 0
			accept := true
			p, err := op.New(op.Options{Scopes: []string{"openid"}, PairwiseSecret: strings.Repeat("p", 32),
				Registration: op.RegistrationOptions{Enabled: true, AllowUnauthenticated: true},
				Authorization: op.BrowserAuthorizationOptions{ValidateRedirectURI: func(_ context.Context, uri string, _ []string, match bool) (bool, error) {
					calls++
					return accept && (match || uri == "https://preview.app.example/cb"), nil
				}}})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			const base = "https://issuer.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("t", 40), Plugins: []auth.Plugin{p, signing}, Store: s, RateLimit: &off})
			must(err)
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			subject := func(uri string) any {
				t.Helper()
				q := url.Values{"client_id": {"paired"}, "response_type": {"code"}, "redirect_uri": {uri}, "scope": {"openid"}, "prompt": {"none"},
					"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
				req := httptest.NewRequest("GET", base+"/api/auth/oauth2/authorize?"+q.Encode(), nil)
				req.AddCookie(h.SessionCookie("browser", true))
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				u, err := url.Parse(out.Header().Get("Location"))
				must(err)
				if !strings.HasPrefix(u.String(), uri+"?") || u.Query().Get("code") == "" {
					t.Fatal("the callback did not receive a code", uri, out.Code, u)
				}
				form := url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {uri}, "client_id": {"paired"}}
				req = httptest.NewRequest("POST", base+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out = httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body struct {
					IDToken string `json:"id_token"`
				}
				if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &body) != nil || body.IDToken == "" {
					t.Fatal("the code exchange failed", uri, out.Code, out.Body.String())
				}
				claims, err := h.VerifyJWT(ctx, body.IDToken, auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "paired"})
				must(err)
				return claims["sub"]
			}
			mac := hmac.New(sha256.New, []byte(strings.Repeat("p", 32)))
			mac.Write([]byte("app.example.owner"))
			pairwise := base64.StdEncoding.EncodeToString(mac.Sum(nil))
			registered, preview := subject("https://app.example/cb"), subject("https://preview.app.example/cb")
			if registered != pairwise || preview != pairwise {
				t.Fatal("a hook-accepted callback changed the pairwise subject", registered, preview, pairwise)
			}
			calls, accept = 0, false
			req := httptest.NewRequest("POST", base+"/api/auth/oauth2/register", strings.NewReader(`{"redirect_uris":["https://preview.app.example/cb"],"token_endpoint_auth_method":"none"}`))
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != 201 || calls != 0 {
				t.Fatal("registration consulted the redirect hook", out.Code, calls, out.Body.String())
			}
		})
	}
}
