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

// Introspecting an opaque access token re-derives the extensions' and the
// host's access-token claims from the stored grant, without a grant type
// or session, below the resource's and the issuer's claims; a refresh
// token's introspection carries none. ValidateAccessToken carries them too,
// for a client and for the issuer. A callback that refuses with an APIError
// makes the token inactive on every path; any other error fails the request.
func TestOpaqueIntrospectionClaims(t *testing.T) {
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
			const secret = "introspection-claims-secret"
			digest := sha256.Sum256([]byte(secret))
			write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","scopes","grantTypes","metadata","referenceId") VALUES ('app','app',?,'client_secret_post','[]',?,?,?,'org-owner')`,
				base64.RawURLEncoding.EncodeToString(digest[:]), `["reports","offline_access"]`, `["authorization_code","refresh_token","urn:test:check"]`, `{"tier":"gold"}`)
			write(`INSERT INTO "oauthResource" ("id","identifier","name","customClaims") VALUES ('urn:reports','urn:reports','Reports',?)`, `{"plan":"resource"}`)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link','urn:reports','app')`)

			var mu sync.Mutex
			var inputs, contributed []op.TokenClaimsInput
			var refuse error
			label := "first"
			p, err := op.New(op.Options{Scopes: []string{"reports", "offline_access"},
				Tokens: op.TokenOptions{CustomAccessTokenClaims: func(_ context.Context, in op.TokenClaimsInput) (map[string]any, error) {
					mu.Lock()
					defer mu.Unlock()
					inputs = append(inputs, in)
					if refuse != nil {
						return nil, refuse
					}
					return map[string]any{"plan": "host", "user_email": in.User.Email, "iss": "https://forged.example.test", "label": label}, nil
				}},
				Extensions: []op.Extension{{AccessTokenClaims: func(_ context.Context, in op.TokenClaimsInput) (map[string]any, error) {
					mu.Lock()
					contributed = append(contributed, in)
					mu.Unlock()
					out := map[string]any{"tier": string(in.Metadata["tier"]), "client_id": "forged"}
					if in.Client != nil && in.Client.ReferenceID != nil {
						out["https://example.test/org"] = *in.Client.ReferenceID
					}
					return out, nil
				}, Grants: map[string]op.GrantHandler{"urn:test:check": func(in op.GrantInput) (op.TokenResponse, error) {
					payload, err := in.Provider.ValidateAccessToken(in.Form.Get("token"), in.Form.Get("caller"))
					if err != nil {
						return op.TokenResponse{}, err
					}
					return op.TokenResponse{AccessToken: "checked", TokenType: "Bearer", Fields: map[string]any{"payload": payload}}, nil
				}}}}})
			must(err)
			const origin = "https://introspection-claims.example.test"
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("i", 40), Store: s, Plugins: []auth.Plugin{p}, RateLimit: new(bool)})
			must(err)
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			raw := rand.Text()
			codeDigest := sha256.Sum256([]byte(raw))
			value, err := json.Marshal(map[string]any{"type": "authorization_code", "userId": "owner", "sessionId": "sid", "referenceId": "tenant-a", "authTime": now.UnixMilli(), "resource": []string{"urn:reports"},
				"query": map[string]any{"client_id": "app", "scope": "reports offline_access", "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:])}})
			must(err)
			write(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`,
				rand.Text(), base64.RawURLEncoding.EncodeToString(codeDigest[:]), string(value), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
			send := func(path string, form url.Values) (int, map[string]any) {
				t.Helper()
				form.Set("client_id", "app")
				form.Set("client_secret", secret)
				req := httptest.NewRequest("POST", origin+"/api/auth"+path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &body))
				return out.Code, body
			}
			post := func(path string, form url.Values) map[string]any {
				t.Helper()
				code, body := send(path, form)
				if code != 200 {
					t.Fatal(path, code, body)
				}
				return body
			}
			validate := func(token, caller string) map[string]any {
				t.Helper()
				payload, _ := post("/oauth2/token", url.Values{"grant_type": {"urn:test:check"}, "token": {token}, "caller": {caller}})["payload"].(map[string]any)
				return payload
			}
			tokens := post("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {raw}, "code_verifier": {verifier}, "resource": {"urn:reports"}})
			if strings.Count(tokens["access_token"].(string), ".") == 2 {
				t.Fatal("the access token is not opaque")
			}
			mu.Lock()
			issued := len(inputs)
			mu.Unlock()
			claims := post("/oauth2/introspect", url.Values{"token": {tokens["access_token"].(string)}})
			if claims["active"] != true || claims["tier"] != `"gold"` || claims["user_email"] != "owner@example.test" || claims["plan"] != "resource" ||
				claims["iss"] != origin+"/api/auth" || claims["client_id"] != "app" || claims["https://example.test/org"] != "org-owner" {
				t.Fatal("introspection did not carry the contributed claims under the resource's and issuer's", claims)
			}
			mu.Lock()
			if len(inputs) != issued+1 {
				t.Fatalf("the host's callback ran %d times at introspection", len(inputs)-issued)
			}
			in := inputs[len(inputs)-1]
			mu.Unlock()
			if in.GrantType != "" || in.SessionID != "" || in.ReferenceID != "tenant-a" || in.ClientID != "app" || in.User == nil || in.User.ID != "owner" ||
				!slices.Equal(in.Resources, []string{"urn:reports"}) || !slices.Contains(in.Scopes, "reports") {
				t.Fatalf("introspection gave the callback %+v", in)
			}
			mu.Lock()
			ext := contributed[len(contributed)-1]
			mu.Unlock()
			if ext.GrantType != "" || ext.SessionID != "" || ext.User == nil || ext.User.ID != "owner" || !slices.Equal(ext.Resources, []string{"urn:reports"}) ||
				!slices.Contains(ext.Scopes, "reports") || string(ext.Metadata["tier"]) != `"gold"` {
				t.Fatalf("introspection gave the contributor %+v", ext)
			}
			refresh := post("/oauth2/introspect", url.Values{"token": {tokens["refresh_token"].(string)}, "token_type_hint": {"refresh_token"}})
			if refresh["active"] != true || refresh["tier"] != nil || refresh["user_email"] != nil {
				t.Fatal("a refresh token's introspection carried contributed claims", refresh)
			}
			access := tokens["access_token"].(string)
			for _, caller := range []string{"app", ""} {
				mu.Lock()
				before := len(inputs)
				mu.Unlock()
				if payload := validate(access, caller); payload["active"] != true || payload["tier"] != `"gold"` || payload["user_email"] != "owner@example.test" ||
					payload["plan"] != "resource" || payload["client_id"] != "app" || payload["https://example.test/org"] != "org-owner" {
					t.Fatalf("ValidateAccessToken for %q did not carry the contributed claims: %v", caller, payload)
				}
				mu.Lock()
				ran := inputs[before:]
				mu.Unlock()
				if len(ran) != 1 || ran[0].GrantType != "" || ran[0].SessionID != "" || ran[0].ReferenceID != "tenant-a" || ran[0].User == nil || ran[0].User.ID != "owner" ||
					!slices.Equal(ran[0].Resources, []string{"urn:reports"}) || !slices.Contains(ran[0].Scopes, "reports") {
					t.Fatalf("ValidateAccessToken for %q gave the callback %+v", caller, ran)
				}
			}
			// The next introspection of the same opaque token carries changed
			// values from the host and the resource.
			mu.Lock()
			label = "second"
			mu.Unlock()
			write(`UPDATE "oauthResource" SET "customClaims"=? WHERE "id"='urn:reports'`, `{"plan":"changed"}`)
			if claims := post("/oauth2/introspect", url.Values{"token": {access}}); claims["active"] != true || claims["label"] != "second" || claims["plan"] != "changed" {
				t.Fatal("introspection kept the claims of an earlier check", claims)
			}
			mu.Lock()
			refuse = &auth.APIError{Status: 403, Code: "LEFT_TENANT", Message: "The user left the tenant"}
			mu.Unlock()
			if claims := post("/oauth2/introspect", url.Values{"token": {access}}); len(claims) != 1 || claims["active"] != false {
				t.Fatal("a refusing callback left the token active at introspection", claims)
			}
			for _, caller := range []string{"app", ""} {
				if payload := validate(access, caller); len(payload) != 1 || payload["active"] != false {
					t.Fatalf("a refusing callback left the token active for %q: %v", caller, payload)
				}
			}
			mu.Lock()
			refuse = errors.New("the claims source is down")
			mu.Unlock()
			if code, body := send("/oauth2/introspect", url.Values{"token": {access}}); code != 500 || body["active"] != nil {
				t.Fatal("a failing callback did not fail introspection", code, body)
			}
			// A disabled client's tokens are inactive to a resource server.
			mu.Lock()
			refuse = nil
			mu.Unlock()
			write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","grantTypes") VALUES ('reader','reader',?,'client_secret_post','[]',?)`,
				base64.RawURLEncoding.EncodeToString(digest[:]), `["client_credentials"]`)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('reader-link','urn:reports','reader')`)
			inspect := func() string {
				t.Helper()
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/introspect", strings.NewReader(url.Values{"token": {access}, "client_id": {"reader"}, "client_secret": {secret}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				return out.Body.String()
			}
			if body := inspect(); !strings.Contains(body, `"active":true`) {
				t.Fatal("the resource server could not introspect the token", body)
			}
			write(`UPDATE "oauthClient" SET "disabled"=? WHERE "clientId"='app'`, true)
			if body := inspect(); !strings.Contains(body, `"active":false`) {
				t.Fatal("a disabled client's token was active", body)
			}
		})
	}
}
