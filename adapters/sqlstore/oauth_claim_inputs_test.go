package sqlstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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
			write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","scopes","grantTypes","metadata","clientCredentialsScopes","referenceId") VALUES ('app','app',?,'client_secret_post','[]',?,?,?,?,'org-owner')`,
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
			machine := exchange(url.Values{"grant_type": {"client_credentials"}, "scope": {"reports"}, "resource": {"urn:reports"}})
			for _, minted := range []map[string]any{first, second, machine} {
				if strings.Count(minted["access_token"].(string), ".") != 2 {
					t.Fatal("a resource token was not a signed JWT", minted)
				}
			}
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
				// The client record names its owner, distinct from the consent
				// tenant.
				if in.Client == nil || in.Client.ClientID != "app" || in.Client.ReferenceID == nil || *in.Client.ReferenceID != "org-owner" {
					t.Fatalf("%s claims for %s got client %+v", kind, grant, in.Client)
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

			// A code without a resource gets an opaque access token, whose
			// introspection runs the contributors again without a grant type
			// or session.
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('sid2','owner','browser2',?,?,?)`, s.date(now), s.date(now), s.date(now.Add(time.Hour)))
			raw = rand.Text()
			digest = sha256.Sum256([]byte(raw))
			value, err = json.Marshal(map[string]any{"type": "authorization_code", "userId": "owner", "sessionId": "sid2", "referenceId": "tenant-a", "authTime": now.UnixMilli(),
				"query": map[string]any{"client_id": "app", "scope": "reports", "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:])}})
			must(err)
			write(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`,
				rand.Text(), base64.RawURLEncoding.EncodeToString(digest[:]), string(value), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
			opaque := exchange(url.Values{"grant_type": {"authorization_code"}, "code": {raw}, "code_verifier": {verifier}})["access_token"].(string)
			if strings.Count(opaque, ".") == 2 {
				t.Fatal("a token without a resource was signed")
			}
			mu.Lock()
			issued := len(inputs["access"])
			mu.Unlock()
			form := url.Values{"token": {opaque}, "client_id": {"app"}, "client_secret": {secret}}
			req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/introspect", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != 200 || !strings.Contains(out.Body.String(), `"active":true`) {
				t.Fatal("the opaque token was not active", out.Code, out.Body.String())
			}
			mu.Lock()
			defer mu.Unlock()
			for _, kind := range []string{"host", "access"} {
				rerun := inputs[kind][len(inputs[kind])-1]
				if len(inputs["access"]) != issued+1 || rerun.GrantType != "" || rerun.SessionID != "" || rerun.ReferenceID != "tenant-a" || rerun.User == nil || rerun.User.ID != "owner" ||
					!slices.Contains(rerun.Scopes, "reports") || string(rerun.Metadata["tier"]) != `"gold"` || rerun.Client == nil || *rerun.Client.ReferenceID != "org-owner" {
					t.Fatalf("introspection gave the %s contributor %+v", kind, rerun)
				}
			}
		})
	}
}

// The host's access token claims reach a signed user access token from the
// code and refresh exchanges, a JWT keeps the values it was signed with,
// and a failing callback fails the exchange while the code or refresh token
// stays usable.
func TestCustomAccessTokenClaimsIssuance(t *testing.T) {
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
			const secret = "claim-issuance-secret"
			secretDigest := sha256.Sum256([]byte(secret))
			write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","scopes","grantTypes") VALUES ('app','app',?,'client_secret_post','[]',?,?)`,
				base64.RawURLEncoding.EncodeToString(secretDigest[:]), `["openid","reports","offline_access"]`, `["authorization_code","refresh_token"]`)
			write(`INSERT INTO "oauthResource" ("id","identifier","name") VALUES ('urn:reports','urn:reports','Reports')`)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link','urn:reports','app')`)
			var mu sync.Mutex
			label := "first"
			var fail error
			p, err := op.New(op.Options{Scopes: []string{"openid", "reports", "offline_access"},
				Tokens: op.TokenOptions{CustomAccessTokenClaims: func(_ context.Context, in op.TokenClaimsInput) (map[string]any, error) {
					mu.Lock()
					defer mu.Unlock()
					if fail != nil {
						return nil, fail
					}
					return map[string]any{"https://example.test/org": in.ReferenceID, "https://example.test/roles": []string{"editor"}, "https://example.test/label": label, "iss": "forged"}, nil
				}}})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			const origin = "https://claim-issuance.example.test"
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("c", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: new(bool)})
			must(err)
			set := func(l string, err error) {
				mu.Lock()
				defer mu.Unlock()
				label, fail = l, err
			}
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			seed := func() string {
				t.Helper()
				raw := rand.Text()
				digest := sha256.Sum256([]byte(raw))
				value, err := json.Marshal(map[string]any{"type": "authorization_code", "userId": "owner", "sessionId": "sid", "referenceId": "tenant-a", "authTime": now.UnixMilli(), "resource": []string{"urn:reports"},
					"query": map[string]any{"client_id": "app", "scope": "openid reports offline_access", "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:])}})
				must(err)
				write(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`,
					rand.Text(), base64.RawURLEncoding.EncodeToString(digest[:]), string(value), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
				return raw
			}
			post := func(path string, form url.Values) (int, map[string]any) {
				t.Helper()
				form.Set("client_id", "app")
				form.Set("client_secret", secret)
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/"+path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &body))
				return out.Code, body
			}
			redeem := func(code string) (int, map[string]any) {
				return post("token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "resource": {"urn:reports"}})
			}
			claims := func(body map[string]any) map[string]any {
				t.Helper()
				token, _ := body["access_token"].(string)
				c, err := h.VerifyJWT(ctx, token, auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:reports", Subject: "owner"})
				must(err)
				return c
			}
			status, first := redeem(seed())
			if status != 200 {
				t.Fatal("the code exchange failed", status, first)
			}
			c := claims(first)
			if roles, _ := c["https://example.test/roles"].([]any); c["https://example.test/org"] != "tenant-a" || len(roles) != 1 || roles[0] != "editor" || c["https://example.test/label"] != "first" || c["iss"] != h.OAuthIssuer() {
				t.Fatal("the signed access token lacks the host claims", c)
			}
			// A JWT keeps the values it was signed with; the next one has the
			// new values.
			set("second", nil)
			if status, info := post("introspect", url.Values{"token": {first["access_token"].(string)}}); status != 200 || info["active"] != true || info["https://example.test/label"] != "first" {
				t.Fatal("introspection replaced a signed token's claims", status, info)
			}
			status, second := post("token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first["refresh_token"].(string)}})
			if status != 200 {
				t.Fatal("the refresh failed", status, second)
			}
			if c := claims(second); c["https://example.test/org"] != "tenant-a" || c["https://example.test/label"] != "second" {
				t.Fatal("the refreshed access token did not ask the host again", c)
			}
			// A failing callback fails the exchange and leaves the code and
			// refresh token usable.
			code := seed()
			set("third", errors.New("claims source down"))
			if status, body := redeem(code); status != 500 || body["access_token"] != nil {
				t.Fatal("a failing claims callback did not fail the code exchange", status, body)
			}
			set("third", &auth.APIError{Status: 403, Code: "LEFT_TENANT", Message: "The user left the tenant"})
			if status, body := redeem(code); status != 403 || body["code"] != "LEFT_TENANT" || body["access_token"] != nil {
				t.Fatal("a refusing claims callback did not answer with its error", status, body)
			}
			set("third", nil)
			if status, body := redeem(code); status != 200 || claims(body)["https://example.test/label"] != "third" {
				t.Fatal("the code was spent by a failed exchange", status, body)
			}
			refresh := second["refresh_token"].(string)
			set("fourth", errors.New("claims source down"))
			if status, body := post("token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}); status != 500 || body["access_token"] != nil {
				t.Fatal("a failing claims callback did not fail the refresh", status, body)
			}
			set("fourth", nil)
			if status, body := post("token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}); status != 200 || claims(body)["https://example.test/label"] != "fourth" {
				t.Fatal("the refresh token was spent by a failed exchange", status, body)
			}
		})
	}
}
