package sqlstore

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// With DisableJWTPlugin, code and refresh exchanges sign ID tokens with
// HS256 keyed by the client secret, discovery advertises HS256 without a
// key set, a public client gets its access token without an ID token, and
// the jwt plugin cannot also be installed.
func TestSecretSignedIDTokens(t *testing.T) {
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
			const origin = "https://secret-signed.example.test"
			var grants []string
			// Extension claims join the ID token only where it has no such
			// claim and never as protocol or standard profile claims.
			extension := op.Extension{
				IDTokenClaims: func(_ context.Context, in op.TokenClaimsInput) (map[string]any, error) {
					grants = append(grants, in.GrantType)
					return map[string]any{"team": "blue", "plan": "extension", "sub": "forged", "email": "forged", "name": "forged", "acr": "forged", "user": in.User.Email}, nil
				},
				UserInfoClaims: func(context.Context, op.UserInfoInput) (map[string]any, error) {
					return map[string]any{"team": "blue", "sub": "forged"}, nil
				},
			}
			second := op.Extension{IDTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
				return map[string]any{"team": "red"}, nil
			}}
			opts := op.Options{Scopes: []string{"openid", "reports", "offline_access"}, DisableJWTPlugin: true, Registration: op.RegistrationOptions{Enabled: true}, Extensions: []op.Extension{extension, second},
				Tokens: op.TokenOptions{CustomIDTokenClaims: func(context.Context, op.IDTokenClaimsInput) (map[string]any, error) {
					return map[string]any{"plan": "host"}, nil
				}}}
			p, err := op.New(opts)
			must(err)
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("h", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			jwtPlugin, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			if _, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("h", 40), Store: s, Plugins: []auth.Plugin{p, jwtPlugin}, RateLimit: &off}); err == nil || !strings.Contains(err.Error(), "DisableJWTPlugin cannot be used with the jwt plugin") {
				t.Fatal("DisableJWTPlugin was accepted with the jwt plugin installed", err)
			}
			doc, err := op.GetOpenIDConfig(h)
			must(err)
			if len(doc.IDTokenSigningAlgorithms) != 1 || doc.IDTokenSigningAlgorithms[0] != "HS256" || doc.JWKSURI != "" || doc.Issuer != origin+"/api/auth" {
				t.Fatal("discovery did not advertise secret-signed ID tokens", doc.IDTokenSigningAlgorithms, doc.JWKSURI, doc.Issuer)
			}
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			signed, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@secret-signed.test", Password: "local id token test password"})
			must(err)
			var sid string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "id" FROM "session" WHERE "userId"=?`), signed.User.ID).Scan(&sid))
			register := func(method string) op.RegisteredClient {
				t.Helper()
				app, err := owner.RegisterOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, TokenEndpointAuthMethod: method,
					GrantTypes: []string{"authorization_code", "refresh_token"}, Scope: "openid reports offline_access"})
				must(err)
				return app
			}
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			code := func(clientID string, resources ...string) string {
				t.Helper()
				raw := rand.Text()
				digest := sha256.Sum256([]byte(raw))
				now := time.Now().UTC()
				fields := map[string]any{"type": "authorization_code", "userId": signed.User.ID, "sessionId": sid, "authTime": now.UnixMilli(),
					"query": map[string]any{"client_id": clientID, "scope": "openid reports offline_access", "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:])}}
				if resources != nil {
					fields["resource"] = resources
				}
				value, err := json.Marshal(fields)
				must(err)
				_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`),
					rand.Text(), base64.RawURLEncoding.EncodeToString(digest[:]), string(value), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
				must(err)
				return raw
			}
			exchange := func(form url.Values) map[string]any {
				t.Helper()
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &body))
				if out.Code != 200 {
					t.Fatal("the exchange failed", out.Code, out.Body.String())
				}
				return body
			}
			// The ID token verifies with the client secret and carries the
			// access token's at_hash.
			check := func(body map[string]any, app op.RegisteredClient) {
				t.Helper()
				token, _ := body["id_token"].(string)
				parts := strings.Split(token, ".")
				if len(parts) != 3 {
					t.Fatal("no secret-signed ID token", body)
				}
				mac := hmac.New(sha256.New, []byte(app.ClientSecret))
				mac.Write([]byte(parts[0] + "." + parts[1]))
				header, _ := base64.RawURLEncoding.DecodeString(parts[0])
				payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
				var claims map[string]any
				must(json.Unmarshal(payload, &claims))
				access := sha256.Sum256([]byte(body["access_token"].(string)))
				if string(header) != `{"alg":"HS256"}` || base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) != parts[2] || claims["aud"] != app.ClientID ||
					claims["iss"] != origin+"/api/auth" || claims["at_hash"] != base64.RawURLEncoding.EncodeToString(access[:16]) {
					t.Fatal("the ID token was not signed with the client secret", string(header), claims)
				}
				if claims["team"] != "blue" || claims["plan"] != "host" || claims["user"] != "owner@secret-signed.test" || claims["sub"] == "forged" || claims["acr"] != "0" || claims["email"] != nil || claims["name"] != nil {
					t.Fatal("extension ID token claims were not added only where allowed", claims)
				}
			}
			confidential := register("client_secret_post")
			// The secret is stored encrypted by default in this mode.
			var storedSecret string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientSecret" FROM "oauthClient" WHERE "clientId"=?`), confidential.ClientID).Scan(&storedSecret))
			if !strings.HasPrefix(storedSecret, "authn.v1.") || strings.Contains(storedSecret, confidential.ClientSecret) {
				t.Fatal("the client secret was not stored encrypted", storedSecret)
			}
			// The client may end sessions, so its ID tokens carry sid.
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "enableEndSession"=? WHERE "clientId"=?`), true, confidential.ClientID)
			must(err)
			// Logout tokens need the jwt plugin.
			logoutURI := "https://app.example.test/logout"
			if _, err := owner.RegisterOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, BackchannelLogoutURI: &logoutURI}); err == nil {
				t.Fatal("a back-channel logout URI was accepted without the jwt plugin")
			}
			first := exchange(url.Values{"grant_type": {"authorization_code"}, "client_id": {confidential.ClientID}, "client_secret": {confidential.ClientSecret}, "code": {code(confidential.ClientID)}, "code_verifier": {verifier}})
			check(first, confidential)
			refreshed := exchange(url.Values{"grant_type": {"refresh_token"}, "client_id": {confidential.ClientID}, "client_secret": {confidential.ClientSecret}, "refresh_token": {first["refresh_token"].(string)}})
			check(refreshed, confidential)
			if len(grants) != 2 || grants[0] != "authorization_code" || grants[1] != "refresh_token" {
				t.Fatal("extension ID token claims did not see the grant type", grants)
			}
			// UserInfo adds the extension's claims under the standard ones.
			req := httptest.NewRequest("GET", origin+"/api/auth/oauth2/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+refreshed["access_token"].(string))
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			var profile map[string]any
			must(json.Unmarshal(out.Body.Bytes(), &profile))
			if out.Code != 200 || profile["team"] != "blue" || profile["sub"] == "forged" {
				t.Fatal("UserInfo did not add the extension's claims", out.Code, profile)
			}
			// A requested resource still gets an opaque access token, which
			// carries the resource and names it at introspection.
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "oauthResource" ("id","identifier","name") VALUES ('reports-api','urn:reports','Reports')`))
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('reports-link','urn:reports',?)`), confidential.ClientID)
			must(err)
			targeted := exchange(url.Values{"grant_type": {"authorization_code"}, "client_id": {confidential.ClientID}, "client_secret": {confidential.ClientSecret}, "code": {code(confidential.ClientID, "urn:reports")},
				"code_verifier": {verifier}, "resource": {"urn:reports"}})
			opaque, _ := targeted["access_token"].(string)
			opaqueDigest := sha256.Sum256([]byte(opaque))
			var resources string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "resources" FROM "oauthAccessToken" WHERE "token"=?`), base64.RawURLEncoding.EncodeToString(opaqueDigest[:])).Scan(&resources))
			if opaque == "" || strings.Contains(opaque, ".") || !sameJSON(resources, `["urn:reports"]`) {
				t.Fatal("a resource request did not get an opaque access token bound to the resource", opaque, resources)
			}
			check(targeted, confidential)
			req = httptest.NewRequest("POST", origin+"/api/auth/oauth2/introspect", strings.NewReader(url.Values{"token": {opaque}, "client_id": {confidential.ClientID}, "client_secret": {confidential.ClientSecret}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out = httptest.NewRecorder()
			h.ServeHTTP(out, req)
			var introspected struct {
				Active bool `json:"active"`
				Aud    any  `json:"aud"`
			}
			must(json.Unmarshal(out.Body.Bytes(), &introspected))
			if audiences, _ := introspected.Aud.([]any); !introspected.Active || !slices.Contains(audiences, any("urn:reports")) {
				t.Fatal("introspection did not name the requested resource", out.Body.String())
			}
			// A public client gets no ID token but may call UserInfo.
			public := register("none")
			body := exchange(url.Values{"grant_type": {"authorization_code"}, "client_id": {public.ClientID}, "code": {code(public.ClientID)}, "code_verifier": {verifier}})
			if body["access_token"] == nil || body["id_token"] != nil {
				t.Fatal("a public client received a secret-signed ID token", body)
			}
			req = httptest.NewRequest("GET", origin+"/api/auth/oauth2/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+body["access_token"].(string))
			out = httptest.NewRecorder()
			h.ServeHTTP(out, req)
			profile = nil
			must(json.Unmarshal(out.Body.Bytes(), &profile))
			if out.Code != 200 || profile["sub"] == nil || profile["sub"] == "" {
				t.Fatal("a public client could not call UserInfo", out.Code, out.Body.String())
			}
			// A secret-signed ID token is a logout hint, checked with the
			// client's stored secret; a forged signature is refused.
			endSession := func(hint string) (int, string) {
				t.Helper()
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/end-session", strings.NewReader(`{"id_token_hint":"`+hint+`"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json")
				req.Header.Set("Origin", origin)
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				return out.Code, strings.TrimSpace(out.Body.String())
			}
			hint := first["id_token"].(string)
			forged := hint[:strings.LastIndex(hint, ".")+1] + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			if code, body := endSession(forged); code != 401 || !strings.Contains(body, "The id_token_hint is invalid") {
				t.Fatal("a forged secret-signed hint was accepted", code, body)
			}
			var live int
			if code, body := endSession(hint); code != 200 || body != "null" {
				t.Fatal("a secret-signed hint did not end the session", code, body)
			}
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "session" WHERE "id"=?`), sid).Scan(&live))
			if live != 0 {
				t.Fatal("the hinted session survived")
			}
		})
	}
}
