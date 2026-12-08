package sqlstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// Tokens and client secrets are stored as digests by default, each computed
// over the value without its configured prefix, and a prefixed refresh token
// rotates. Without the jwt plugin a client secret is stored encrypted and
// still authenticates.
func TestStoragePrefixes(t *testing.T) {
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
			const origin = "https://prefixes.example.test"
			off := false
			registration := op.RegistrationOptions{Enabled: true, SecretPrefix: "myapp_cs_"}
			p, err := op.New(op.Options{Scopes: []string{"reports", "offline_access"}, Registration: registration, Tokens: op.TokenOptions{OpaquePrefix: "myapp_at_", RefreshPrefix: "myapp_rt_"}})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("p", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p, signing}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			signed, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@prefixes.test", Password: "local prefix test password"})
			must(err)
			var sid string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "id" FROM "session" WHERE "userId"=?`), signed.User.ID).Scan(&sid))
			app, err := owner.RegisterOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, TokenEndpointAuthMethod: "client_secret_post",
				GrantTypes: []string{"authorization_code", "refresh_token"}, Scope: "reports offline_access"})
			must(err)
			digest := func(v string) string {
				sum := sha256.Sum256([]byte(v))
				return base64.RawURLEncoding.EncodeToString(sum[:])
			}
			column := func(table, column, where string, args ...any) (values []string) {
				t.Helper()
				rows, err := s.db.QueryContext(ctx, s.bind(`SELECT "`+column+`" FROM "`+table+`" WHERE `+where), args...)
				must(err)
				defer rows.Close()
				for rows.Next() {
					var v string
					must(rows.Scan(&v))
					values = append(values, v)
				}
				must(rows.Err())
				return values
			}
			secret, ok := strings.CutPrefix(app.ClientSecret, "myapp_cs_")
			if stored := column("oauthClient", "clientSecret", `"clientId"=?`, app.ClientID); !ok || len(stored) != 1 || stored[0] != digest(secret) {
				t.Fatal("the client secret was not stored as the digest of its unprefixed value", app.ClientSecret, stored)
			}
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			raw := rand.Text()
			now := time.Now().UTC()
			value, err := json.Marshal(map[string]any{"type": "authorization_code", "userId": signed.User.ID, "sessionId": sid,
				"query": map[string]any{"client_id": app.ClientID, "scope": "reports offline_access", "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:])}})
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`),
				rand.Text(), digest(raw), string(value), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
			must(err)
			exchange := func(h *auth.Auth, form url.Values) (int, map[string]any) {
				t.Helper()
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &body))
				return out.Code, body
			}
			status, body := exchange(h, url.Values{"grant_type": {"authorization_code"}, "client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "code": {raw}, "code_verifier": {verifier}})
			access, _ := body["access_token"].(string)
			refresh, _ := body["refresh_token"].(string)
			accessRaw, accessPrefixed := strings.CutPrefix(access, "myapp_at_")
			refreshRaw, refreshPrefixed := strings.CutPrefix(refresh, "myapp_rt_")
			if status != 200 || !accessPrefixed || !refreshPrefixed {
				t.Fatal("the issued tokens lack their prefixes", status, body)
			}
			if len(column("oauthAccessToken", "token", `"token"=?`, digest(accessRaw))) != 1 || len(column("oauthRefreshToken", "token", `"token"=?`, digest(refreshRaw))) != 1 {
				t.Fatal("the tokens were not stored as digests of their unprefixed values")
			}
			for _, v := range []string{access, accessRaw, refresh, refreshRaw, digest(access), digest(refresh)} {
				if len(column("oauthAccessToken", "token", `"token"=?`, v))+len(column("oauthRefreshToken", "token", `"token"=?`, v)) != 0 {
					t.Fatal("a token was stored in another form", v)
				}
			}
			if status, rotated := exchange(h, url.Values{"grant_type": {"refresh_token"}, "client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "refresh_token": {refresh}}); status != 200 ||
				!strings.HasPrefix(rotated["refresh_token"].(string), "myapp_rt_") || !strings.HasPrefix(rotated["access_token"].(string), "myapp_at_") {
				t.Fatal("a prefixed refresh token did not rotate", status, rotated)
			}
			// Without the jwt plugin the secret is stored encrypted.
			unsigned, err := op.New(op.Options{Scopes: []string{"reports"}, DisableJWTPlugin: true, Registration: registration, ClientPrivileges: func(context.Context, op.ClientAccess) (bool, error) { return true, nil }})
			must(err)
			plain, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("p", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{unsigned}, RateLimit: &off})
			must(err)
			second, err := client.New(origin, &http.Client{Transport: guestTransport{plain}})
			must(err)
			_, err = second.SignInEmail(ctx, client.SignInRequest{Email: "owner@prefixes.test", Password: "local prefix test password"})
			must(err)
			machine, err := second.RegisterOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_post"})
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "clientCredentialsScopes"=? WHERE "clientId"=?`), `["reports"]`, machine.ClientID)
			must(err)
			stored := column("oauthClient", "clientSecret", `"clientId"=?`, machine.ClientID)
			if len(stored) != 1 || !strings.HasPrefix(stored[0], "authn.v1.") || strings.Contains(stored[0], strings.TrimPrefix(machine.ClientSecret, "myapp_cs_")) {
				t.Fatal("without the jwt plugin the secret was not stored encrypted", stored)
			}
			if status, body := exchange(plain, url.Values{"grant_type": {"client_credentials"}, "client_id": {machine.ClientID}, "client_secret": {machine.ClientSecret}}); status != 200 || body["access_token"] == nil {
				t.Fatal("an encrypted secret did not authenticate", status, body)
			}
		})
	}
}
