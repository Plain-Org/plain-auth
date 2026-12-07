package sqlstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// Access and ID token claim contributors see the client, scopes, grant
// type, resources, the tenant the consent was given for and the live
// session the tokens are issued for. A refresh keeps the family's tenant,
// and names no session once it expired. Client tokens have neither a
// tenant nor a session.
func TestTokenClaimInputs(t *testing.T) {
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
			const secret = "claim-input-secret"
			secretDigest := sha256.Sum256([]byte(secret))
			write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","scopes","grantTypes","metadata","clientCredentialsScopes") VALUES ('app','app',?,'client_secret_post','[]',?,?,?,?)`,
				base64.RawURLEncoding.EncodeToString(secretDigest[:]), `["openid","reports","offline_access"]`, `["authorization_code","refresh_token","client_credentials"]`, `{"tier":"gold"}`, `["reports"]`)
			write(`INSERT INTO "oauthResource" ("id","identifier","name") VALUES ('urn:reports','urn:reports','Reports')`)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link','urn:reports','app')`)

			var mu sync.Mutex
			inputs := map[string][]op.TokenClaimsInput{}
			record := func(kind string) func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
				return func(_ context.Context, in op.TokenClaimsInput) (map[string]any, error) {
					mu.Lock()
					defer mu.Unlock()
					inputs[kind] = append(inputs[kind], in)
					return nil, nil
				}
			}
			p, err := op.New(op.Options{Scopes: []string{"openid", "reports", "offline_access"},
				Tokens:     op.TokenOptions{CustomAccessTokenClaims: record("host")},
				Extensions: []op.Extension{{AccessTokenClaims: record("access"), IDTokenClaims: record("id")}}})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			const origin = "https://claim-inputs.example.test"
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("c", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: new(bool)})
			must(err)
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			raw := rand.Text()
			digest := sha256.Sum256([]byte(raw))
			value, err := json.Marshal(map[string]any{"type": "authorization_code", "userId": "owner", "sessionId": "sid", "referenceId": "tenant-a", "authTime": now.UnixMilli(), "resource": []string{"urn:reports"},
				"query": map[string]any{"client_id": "app", "scope": "openid reports offline_access", "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:])}})
			must(err)
			write(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`,
				rand.Text(), base64.RawURLEncoding.EncodeToString(digest[:]), string(value), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
			exchange := func(form url.Values) map[string]any {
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
			first := exchange(url.Values{"grant_type": {"authorization_code"}, "code": {raw}, "code_verifier": {verifier}, "resource": {"urn:reports"}})
			second := exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first["refresh_token"].(string)}})
			exchange(url.Values{"grant_type": {"client_credentials"}, "scope": {"reports"}, "resource": {"urn:reports"}})
			// After the session expires, an offline refresh names no session.
			write(`UPDATE "session" SET "expiresAt"=? WHERE "id"='sid'`, s.date(now.Add(-time.Minute)))
			exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {second["refresh_token"].(string)}})

			check := func(kind string, i int, grant, reference, session string, user bool) {
				t.Helper()
				if len(inputs[kind]) <= i {
					t.Fatalf("%s claims were asked %d times", kind, len(inputs[kind]))
				}
				in := inputs[kind][i]
				if in.ClientID != "app" || in.GrantType != grant || in.ReferenceID != reference || in.SessionID != session || (in.User != nil) != user {
					t.Fatalf("%s claims for %s got client %q grant %q reference %q session %q user %v", kind, grant, in.ClientID, in.GrantType, in.ReferenceID, in.SessionID, in.User != nil)
				}
				if !slices.Equal(in.Resources, []string{"urn:reports"}) {
					t.Fatalf("%s claims for %s got resources %v", kind, grant, in.Resources)
				}
				if !slices.Contains(in.Scopes, "reports") || string(in.Metadata["tier"]) != `"gold"` {
					t.Fatalf("%s claims for %s got scopes %v and metadata %v", kind, grant, in.Scopes, in.Metadata)
				}
			}
			for _, kind := range []string{"host", "access"} {
				check(kind, 0, "authorization_code", "tenant-a", "sid", true)
				check(kind, 1, "refresh_token", "tenant-a", "sid", true)
				check(kind, 2, "client_credentials", "", "", false)
				check(kind, 3, "refresh_token", "tenant-a", "", true)
			}
			check("id", 0, "authorization_code", "tenant-a", "sid", true)
			check("id", 1, "refresh_token", "tenant-a", "sid", true)
			check("id", 2, "refresh_token", "tenant-a", "", true)
		})
	}
}
