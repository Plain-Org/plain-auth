package sqlstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// PKCE at authorization: a confidential client whose registration relaxes
// it may omit the challenge, and its code redeems with the secret alone; a
// confidential client without that setting and every public client need a
// challenge; plain is never accepted; offline access without PKCE needs
// openid and a nonce; and a registration default that relaxes PKCE is
// stored on a new client.
func TestAuthorizationPKCERequirement(t *testing.T) {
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
			const callback = "https://app.example.test/cb"
			const secret = "pkce-policy-secret"
			sum := sha256.Sum256([]byte(secret))
			client := func(id, method string, relaxed any) {
				var stored any
				if method != "none" {
					stored = base64.RawURLEncoding.EncodeToString(sum[:])
				}
				write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","scopes","grantTypes","requirePKCE","skipConsent") VALUES (?,?,?,?,?,?,?,?,?)`,
					id, id, stored, method, `["`+callback+`"]`, `["reports","offline_access","openid"]`, `["authorization_code","refresh_token"]`, relaxed, true)
			}
			client("legacy", "client_secret_post", false)
			client("strictconf", "client_secret_post", nil)
			client("pubopt", "none", false)
			const base = "https://issuer.example.test"
			host := func(r op.RegistrationOptions) *auth.Auth {
				t.Helper()
				p, err := op.New(op.Options{Scopes: []string{"reports", "offline_access", "openid"}, Registration: r})
				must(err)
				signing, err := auth.NewJWT(auth.JWTOptions{})
				must(err)
				h, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("k", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: new(bool)})
				must(err)
				return h
			}
			h := host(op.RegistrationOptions{})
			authorize := func(h *auth.Auth, id string, extra url.Values) url.Values {
				t.Helper()
				q := url.Values{"client_id": {id}, "response_type": {"code"}, "redirect_uri": {callback}, "scope": {"reports"}, "state": {"s"}}
				for k, v := range extra {
					q[k] = v
				}
				req := httptest.NewRequest("GET", base+"/api/auth/oauth2/authorize?"+q.Encode(), nil)
				req.AddCookie(h.SessionCookie("browser", true))
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				u, err := url.Parse(out.Header().Get("Location"))
				must(err)
				if out.Code != 302 || u.Scheme+"://"+u.Host+u.Path != callback || u.Query().Get("state") != "s" {
					t.Fatal("authorize did not answer at the callback", id, out.Code, out.Body.String())
				}
				return u.Query()
			}
			// A relaxed confidential client gets a code without PKCE, which
			// redeems with its secret alone.
			code := authorize(h, "legacy", nil).Get("code")
			if code == "" {
				t.Fatal("a relaxed confidential client got no code without PKCE")
			}
			form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"legacy"}, "client_secret": {secret}, "code": {code}, "redirect_uri": {callback}}
			req := httptest.NewRequest("POST", base+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != 200 || !strings.Contains(out.Body.String(), "access_token") {
				t.Fatal("a code issued without PKCE did not redeem with the secret", out.Code, out.Body.String())
			}
			// A confidential client without the setting and a public client
			// need a challenge, even a public client registered as relaxed.
			for _, id := range []string{"strictconf", "pubopt"} {
				if q := authorize(h, id, nil); q.Get("error") != "invalid_request" || q.Has("code") {
					t.Fatal("a client that needs PKCE got past authorize without it", id, q)
				}
			}
			// With an S256 challenge they get a code that redeems with its
			// verifier.
			verifier := strings.Repeat("k", 64)
			challenge := sha256.Sum256([]byte(verifier))
			s256 := url.Values{"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}
			for _, id := range []string{"strictconf", "pubopt"} {
				code := authorize(h, id, s256).Get("code")
				form := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}}
				if id == "strictconf" {
					form.Set("client_secret", secret)
				}
				req := httptest.NewRequest("POST", base+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				if code == "" || out.Code != 200 || !strings.Contains(out.Body.String(), "access_token") {
					t.Fatal("an S256 code did not redeem with its verifier", id, out.Code, out.Body.String())
				}
			}
			// plain is never accepted.
			for _, id := range []string{"legacy", "strictconf", "pubopt"} {
				if q := authorize(h, id, url.Values{"code_challenge": {strings.Repeat("c", 43)}, "code_challenge_method": {"plain"}}); q.Get("error") != "invalid_request" || q.Has("code") {
					t.Fatal("a plain challenge was accepted", id, q)
				}
			}
			// Offline access without PKCE needs openid and a nonce.
			for _, extra := range []url.Values{{"scope": {"reports offline_access"}}, {"scope": {"openid offline_access"}}} {
				if q := authorize(h, "legacy", extra); q.Get("error") != "invalid_request" || q.Has("code") {
					t.Fatal("offline access without PKCE or a nonce was granted", extra, q)
				}
			}
			if q := authorize(h, "legacy", url.Values{"scope": {"openid offline_access"}, "nonce": {"n-1"}}); q.Get("code") == "" {
				t.Fatal("offline access with openid and a nonce was refused without PKCE", q)
			}
			// A registration default that relaxes PKCE is stored on a new
			// confidential client, which then gets a code without it.
			off := false
			relaxed := host(op.RegistrationOptions{Enabled: true, RequirePKCE: &off})
			body, err := json.Marshal(map[string]any{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "client_secret_post", "scope": "reports"})
			must(err)
			req = httptest.NewRequest("POST", base+"/api/auth/oauth2/register", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", base)
			req.AddCookie(relaxed.SessionCookie("browser", true))
			out = httptest.NewRecorder()
			relaxed.ServeHTTP(out, req)
			var registered struct {
				ClientID    string `json:"client_id"`
				RequirePKCE *bool  `json:"require_pkce"`
			}
			must(json.Unmarshal(out.Body.Bytes(), &registered))
			var stored *bool
			if out.Code == 201 {
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "requirePKCE" FROM "oauthClient" WHERE "clientId"=?`), registered.ClientID).Scan(&stored))
			}
			if out.Code != 201 || stored == nil || *stored {
				t.Fatal("a registration under a relaxed default did not store require_pkce false", out.Code, out.Body.String(), stored)
			}
			write(`UPDATE "oauthClient" SET "skipConsent"=? WHERE "clientId"=?`, true, registered.ClientID)
			if q := authorize(relaxed, registered.ClientID, nil); q.Get("code") == "" {
				t.Fatal("a client registered as relaxed got no code without PKCE", q)
			}
		})
	}
}
