package sqlstore

import (
	"crypto/rand"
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

// Token lifetimes: when several limits apply the earliest expiry wins, a
// scope's lifetime and a resource's lifetimes only shorten the defaults,
// and each refresh restarts the refresh token's window, so a client that
// refreshes keeps its grant.
func TestTokenLifetimeLimits(t *testing.T) {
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
			const secret = "lifetime-secret"
			secretDigest := sha256.Sum256([]byte(secret))
			write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","scopes","grantTypes") VALUES ('app','app',?,'client_secret_post','[]',?,?)`,
				base64.RawURLEncoding.EncodeToString(secretDigest[:]), `["read:payments","write:payments","offline_access"]`, `["authorization_code","refresh_token"]`)
			// A resource whose lifetimes exceed the provider's defaults.
			write(`INSERT INTO "oauthResource" ("id","identifier","name","accessTokenTtl","refreshTokenTtl") VALUES ('long','urn:long','Long',?,?)`, 7200, 60*24*3600)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link','urn:long','app')`)
			// A resource with a shorter access lifetime, and one without its own.
			write(`INSERT INTO "oauthResource" ("id","identifier","name","accessTokenTtl") VALUES ('short','urn:short','Short',?)`, 120)
			write(`INSERT INTO "oauthResource" ("id","identifier","name") VALUES ('plain','urn:plain','Plain')`)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link-short','urn:short','app'),('link-plain','urn:plain','app')`)
			p, err := op.New(op.Options{Scopes: []string{"read:payments", "write:payments", "offline_access"},
				Tokens: op.TokenOptions{ScopeLifetimes: map[string]time.Duration{"write:payments": 5 * time.Minute, "read:payments": 30 * time.Minute}}})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			const origin = "https://lifetimes.example.test"
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("l", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: new(bool)})
			must(err)
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			digest := func(v string) string {
				d := sha256.Sum256([]byte(v))
				return base64.RawURLEncoding.EncodeToString(d[:])
			}
			post := func(form url.Values) map[string]any {
				t.Helper()
				form.Set("client_id", "app")
				form.Set("client_secret", secret)
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &body))
				if out.Code != 200 {
					t.Fatal("the exchange failed", out.Code, body)
				}
				return body
			}
			exchange := func(scope string, resources ...string) map[string]any {
				t.Helper()
				raw := rand.Text()
				fields := map[string]any{"type": "authorization_code", "userId": "owner", "sessionId": "sid", "authTime": now.UnixMilli(),
					"query": map[string]any{"client_id": "app", "scope": scope, "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:])}}
				if resources != nil {
					fields["resource"] = resources
				}
				value, err := json.Marshal(fields)
				must(err)
				write(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`,
					rand.Text(), digest(raw), string(value), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
				return post(url.Values{"grant_type": {"authorization_code"}, "code": {raw}, "code_verifier": {verifier}, "resource": resources})
			}
			refreshExpiry := func(token string) time.Duration {
				t.Helper()
				var expires time.Time
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "expiresAt" FROM "oauthRefreshToken" WHERE "token"=?`), digest(token)).Scan(&expires))
				return time.Until(expires)
			}
			// The earliest scope lifetime wins; one scope gets its own.
			if body := exchange("read:payments write:payments"); body["expires_in"] != float64(300) {
				t.Fatal("two scope lifetimes did not give the earliest expiry", body["expires_in"])
			}
			if body := exchange("read:payments"); body["expires_in"] != float64(1800) {
				t.Fatal("a scope lifetime was not applied", body["expires_in"])
			}
			// A resource's longer lifetimes do not extend the defaults.
			long := exchange("offline_access", "urn:long")
			if long["expires_in"] != float64(3600) {
				t.Fatal("a resource extended the access lifetime", long["expires_in"])
			}
			if d := refreshExpiry(long["refresh_token"].(string)); d < 30*24*time.Hour-time.Minute || d > 30*24*time.Hour+time.Minute {
				t.Fatal("a resource extended the refresh lifetime", d)
			}
			// The access lifetime is the earliest of the scope or default
			// lifetime and every requested resource's accessTokenTtl, also at
			// refresh.
			short := exchange("offline_access", "urn:short")
			for _, tc := range []struct {
				body map[string]any
				want float64
				what string
			}{
				{short, 120, "a resource's shorter lifetime"},
				{exchange("offline_access", "urn:plain"), 3600, "a resource without its own lifetime"},
				{exchange("offline_access", "urn:short", "urn:long"), 120, "the earliest resource lifetime"},
				{exchange("write:payments", "urn:long"), 300, "a scope lifetime earlier than the resource's"},
				{exchange("read:payments", "urn:short"), 120, "a resource lifetime earlier than the scope's"},
				{post(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {short["refresh_token"].(string)}, "resource": {"urn:short"}}), 120, "a refreshed token for the shorter resource"},
			} {
				if tc.body["expires_in"] != tc.want {
					t.Fatal(tc.what, "gave", tc.body["expires_in"], "want", tc.want)
				}
			}
			// A resource without its own lifetime takes the configured access
			// lifetime, here longer than an hour, and a shorter resource still
			// wins.
			wide, err := op.New(op.Options{Scopes: []string{"read:payments", "write:payments", "offline_access"}, Tokens: op.TokenOptions{AccessLifetime: 3 * time.Hour}})
			must(err)
			wideSigning, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			narrow := h
			h, err = auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("l", 40), Store: s, Plugins: []auth.Plugin{wide, wideSigning}, RateLimit: new(bool)})
			must(err)
			if body := exchange("offline_access", "urn:plain"); body["expires_in"] != float64(3*3600) {
				t.Fatal("a resource without a lifetime did not take the configured access lifetime", body["expires_in"])
			}
			if body := exchange("offline_access", "urn:plain", "urn:short"); body["expires_in"] != float64(120) {
				t.Fatal("a shorter resource lifetime did not win over the configured one", body["expires_in"])
			}
			h = narrow
			// A refresh restarts the window: a token near its end is replaced by
			// one with a whole new lifetime.
			write(`UPDATE "oauthRefreshToken" SET "expiresAt"=? WHERE "token"=?`, s.date(time.Now().Add(100*time.Second)), digest(long["refresh_token"].(string)))
			rotated := post(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {long["refresh_token"].(string)}, "resource": {"urn:long"}})
			if d := refreshExpiry(rotated["refresh_token"].(string)); d < 30*24*time.Hour-time.Minute {
				t.Fatal("a refresh did not restart the refresh window", d)
			}
			// Deleting the user's consent revokes nothing already issued.
			write(`INSERT INTO "oauthConsent" ("id","clientId","userId","scopes","createdAt","updatedAt") VALUES ('approval','app','owner',?,?,?)`, `["offline_access"]`, s.date(now), s.date(now))
			req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/delete-consent", strings.NewReader(`{"id":"approval"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", origin)
			req.AddCookie(h.SessionCookie("browser", true))
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != 200 {
				t.Fatal("the consent was not deleted", out.Code, out.Body.String())
			}
			if again := post(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rotated["refresh_token"].(string)}, "resource": {"urn:long"}}); again["refresh_token"] == nil {
				t.Fatal("deleting the consent ended the refresh token", again)
			}
		})
	}
}
