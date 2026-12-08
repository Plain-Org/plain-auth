package sqlstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// Redeeming a resource-targeted code: the token's resources are the
// requested ones, which the code must have authorized, or the code's;
// each must still be configured, enabled and linked; allowed scopes narrow
// the grant and the resources' lifetimes cap the tokens; and a refused
// redemption leaves the code usable. Refresh exchanges keep the family's
// resources and apply the same policy, from rotation.
func TestAuthorizationCodeResources(t *testing.T) {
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
			secret := "code-resource-secret"
			secretDigest := sha256.Sum256([]byte(secret))
			write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","scopes","grantTypes","clientCredentialsScopes") VALUES ('app','app',?,'client_secret_post','[]',?,?,?)`,
				base64.RawURLEncoding.EncodeToString(secretDigest[:]), `["openid","reports","billing","offline_access"]`, `["authorization_code","refresh_token","client_credentials"]`, `["reports"]`)
			for _, r := range []struct {
				id              string
				allowed         any
				access, refresh any
				linked          bool
			}{{"urn:reports", `["openid","reports","offline_access"]`, 120, 600, true}, {"urn:audit", nil, nil, nil, true}, {"urn:loose", nil, nil, nil, false}, {"urn:narrow", `["reports"]`, nil, nil, true}} {
				write(`INSERT INTO "oauthResource" ("id","identifier","name","allowedScopes","accessTokenTtl","refreshTokenTtl") VALUES (?,?,?,?,?,?)`, r.id, r.id, r.id, r.allowed, r.access, r.refresh)
				if r.linked {
					write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES (?,?,'app')`, "link-"+r.id, r.id)
				}
			}
			const origin = "https://issuer.example.test"
			// The opaque tokens show the stored resources; signed ones follow.
			newHost := func(opaque bool, allowUnlinked ...bool) *auth.Auth {
				t.Helper()
				p, err := op.New(op.Options{Scopes: []string{"openid", "reports", "billing", "offline_access"}, Tokens: op.TokenOptions{OpaqueResourceTokens: opaque, AllowUnlinkedResources: len(allowUnlinked) > 0}})
				must(err)
				// An RS256 key beside the default EdDSA one lets a resource pin it.
				signing, err := auth.NewJWT(auth.JWTOptions{AdditionalAlgorithms: []string{"RS256"}})
				must(err)
				off := false
				h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("c", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: &off})
				must(err)
				return h
			}
			h := newHost(true)
			userInfo := origin + "/api/auth/oauth2/userinfo"
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			code := func(scope string, value map[string]any) string {
				t.Helper()
				raw := rand.Text()
				digest := sha256.Sum256([]byte(raw))
				query := map[string]any{"client_id": "app", "scope": scope, "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:])}
				if legacy, ok := value["legacy"]; ok {
					query["resource"] = legacy
					delete(value, "legacy")
				}
				value["type"], value["userId"], value["sessionId"], value["authTime"], value["query"] = "authorization_code", "owner", "sid", now.UnixMilli(), query
				encoded, err := json.Marshal(value)
				must(err)
				write(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`,
					rand.Text(), base64.RawURLEncoding.EncodeToString(digest[:]), string(encoded), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
				return raw
			}
			exchange := func(raw string, resources ...string) (int, map[string]any) {
				t.Helper()
				form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "client_secret": {secret}, "code": {raw}, "code_verifier": {verifier}, "resource": resources}
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &body))
				return out.Code, body
			}
			stored := func(table, column, token string) string {
				t.Helper()
				digest := sha256.Sum256([]byte(token))
				var v *string
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "`+column+`" FROM "`+table+`" WHERE "token"=?`), base64.RawURLEncoding.EncodeToString(digest[:])).Scan(&v))
				if v == nil {
					return ""
				}
				return *v
			}
			// Allowed scopes narrow the grant and the resource's lifetimes cap
			// both tokens, which carry the resource.
			status, body := exchange(code("openid reports billing offline_access", map[string]any{"resource": []string{"urn:reports"}}))
			if status != 200 || body["scope"] != "openid reports offline_access" || body["expires_in"] != float64(120) || body["refresh_token"] == nil || body["id_token"] == nil {
				t.Fatal("the resource policy was not applied", status, body)
			}
			access, refresh := body["access_token"].(string), body["refresh_token"].(string)
			if !sameJSON(stored("oauthAccessToken", "resources", access), `["urn:reports"]`) || !sameJSON(stored("oauthRefreshToken", "resources", refresh), `["urn:reports"]`) {
				t.Fatal("the tokens did not carry the resource")
			}
			var refreshExpires time.Time
			digest := sha256.Sum256([]byte(refresh))
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "expiresAt" FROM "oauthRefreshToken" WHERE "token"=?`), base64.RawURLEncoding.EncodeToString(digest[:])).Scan(&refreshExpires))
			if d := refreshExpires.Sub(now); d < 590*time.Second || d > 610*time.Second {
				t.Fatal("the refresh lifetime was not capped by the resource", d)
			}
			// Introspection names the resource and, for openid, UserInfo.
			form := url.Values{"token": {access}, "client_id": {"app"}, "client_secret": {secret}}
			req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/introspect", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			var introspected struct {
				Active bool `json:"active"`
				Aud    any  `json:"aud"`
			}
			must(json.Unmarshal(out.Body.Bytes(), &introspected))
			audiences, _ := introspected.Aud.([]any)
			if !introspected.Active || len(audiences) != 2 || audiences[0] != "urn:reports" || audiences[1] != userInfo {
				t.Fatal("introspection did not name the resource and UserInfo", out.Body.String())
			}
			// Deleting the user's consent ends no issued token: the access
			// token stays active and the refresh token rotates below.
			write(`INSERT INTO "oauthConsent" ("id","clientId","userId","scopes","createdAt","updatedAt") VALUES ('approval','app','owner',?,?,?)`, `["openid","reports","offline_access"]`, s.date(now), s.date(now))
			req = httptest.NewRequest("POST", origin+"/api/auth/oauth2/delete-consent", strings.NewReader(`{"id":"approval"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", origin)
			req.AddCookie(h.SessionCookie("browser", true))
			out = httptest.NewRecorder()
			h.ServeHTTP(out, req)
			var consents int
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthConsent" WHERE "id"='approval'`)).Scan(&consents))
			if out.Code != 200 || consents != 0 {
				t.Fatal("the consent was not deleted", out.Code, out.Body.String(), consents)
			}
			req = httptest.NewRequest("POST", origin+"/api/auth/oauth2/introspect", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out = httptest.NewRecorder()
			h.ServeHTTP(out, req)
			introspected.Active = false
			must(json.Unmarshal(out.Body.Bytes(), &introspected))
			if !introspected.Active {
				t.Fatal("deleting the consent ended an issued access token", out.Body.String())
			}
			// A requested subset becomes the token's resources; the refresh
			// token keeps those the code authorized.
			status, body = exchange(code("reports offline_access", map[string]any{"resource": []string{"urn:reports", "urn:audit"}}), "urn:audit")
			if status != 200 || !sameJSON(stored("oauthAccessToken", "resources", body["access_token"].(string)), `["urn:audit"]`) ||
				!sameJSON(stored("oauthRefreshToken", "resources", body["refresh_token"].(string)), `["urn:reports","urn:audit"]`) {
				t.Fatal("a requested subset was not applied", status, body)
			}
			family := body["refresh_token"].(string)
			// A refresh exchange keeps the family's resources and policy.
			rotate := func(token string, resources ...string) (int, map[string]any) {
				t.Helper()
				form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "client_secret": {secret}, "refresh_token": {token}, "resource": resources}
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var reply map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &reply))
				return out.Code, reply
			}
			// The refresh token rotates after its consent was deleted.
			status, body = rotate(refresh)
			if status != 200 || body["scope"] != "openid reports offline_access" || body["expires_in"] != float64(120) ||
				!sameJSON(stored("oauthAccessToken", "resources", body["access_token"].(string)), `["urn:reports"]`) ||
				!sameJSON(stored("oauthRefreshToken", "resources", body["refresh_token"].(string)), `["urn:reports"]`) {
				t.Fatal("a refresh did not keep the family's resources and policy", status, body)
			}
			digest = sha256.Sum256([]byte(body["refresh_token"].(string)))
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "expiresAt" FROM "oauthRefreshToken" WHERE "token"=?`), base64.RawURLEncoding.EncodeToString(digest[:])).Scan(&refreshExpires))
			if d := time.Until(refreshExpires); d < 580*time.Second || d > 610*time.Second {
				t.Fatal("the rotated refresh token was not capped by the resource from rotation", d)
			}
			// A resource outside the family is refused and the parent stays usable.
			if status, reply := rotate(family, "urn:loose"); status != 400 || reply["error"] != "invalid_target" || reply["error_description"] != "requested resource invalid" {
				t.Fatal("a resource outside the family was accepted", status, reply)
			}
			// A requested subset narrows the access token; the rotated token
			// keeps the family, and a resource without a lifetime gives the
			// default one.
			status, body = rotate(family, "urn:audit")
			if status != 200 || body["expires_in"] != float64(3600) || !sameJSON(stored("oauthAccessToken", "resources", body["access_token"].(string)), `["urn:audit"]`) ||
				!sameJSON(stored("oauthRefreshToken", "resources", body["refresh_token"].(string)), `["urn:reports","urn:audit"]`) {
				t.Fatal("a refresh subset was not applied", status, body)
			}
			family = body["refresh_token"].(string)
			// A disabled resource refuses the refresh and keeps the parent.
			write(`UPDATE "oauthResource" SET "disabled"=? WHERE "identifier"='urn:reports'`, true)
			if status, reply := rotate(family); status != 400 || reply["error"] != "invalid_target" {
				t.Fatal("a disabled resource did not refuse the refresh", status, reply)
			}
			write(`UPDATE "oauthResource" SET "disabled"=? WHERE "identifier"='urn:reports'`, false)
			// An unlinked family resource refuses the refresh too.
			write(`DELETE FROM "oauthClientResource" WHERE "id"='link-urn:audit'`)
			if status, reply := rotate(family); status != 400 || reply["error"] != "invalid_target" || !strings.Contains(reply["error_description"].(string), "not linked") {
				t.Fatal("an unlinked family resource did not refuse the refresh", status, reply)
			}
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link-urn:audit','urn:audit','app')`)
			status, body = rotate(family)
			if status != 200 {
				t.Fatal("a refused refresh spent the parent", status, body)
			}
			// Reuse of the rotated parent ends the family even when the
			// resources' policy would refuse it.
			write(`UPDATE "oauthResource" SET "disabled"=? WHERE "identifier"='urn:audit'`, true)
			if status, reply := rotate(family); status != 400 || reply["error"] != "invalid_grant" {
				t.Fatal("reuse under a refusing policy was not treated as reuse", status, reply)
			}
			write(`UPDATE "oauthResource" SET "disabled"=? WHERE "identifier"='urn:audit'`, false)
			if status, reply := rotate(body["refresh_token"].(string)); status != 400 {
				t.Fatal("reuse did not end the family", status, reply)
			}
			// A resource the code did not authorize, a disabled or an unlinked
			// one is refused, and the code stays usable.
			refused := func(raw string, resources ...string) {
				t.Helper()
				if status, body := exchange(raw, resources...); status != 400 || body["error"] != "invalid_target" {
					t.Fatal("a resource was not refused", resources, status, body)
				}
			}
			raw := code("reports", map[string]any{"resource": []string{"urn:reports"}})
			refused(raw, "urn:audit")
			if status, body := exchange(raw); status != 200 {
				t.Fatal("a refused redemption spent the code", status, body)
			}
			raw = code("reports", map[string]any{"resource": []string{"urn:audit"}})
			write(`UPDATE "oauthResource" SET "disabled"=? WHERE "identifier"='urn:audit'`, true)
			refused(raw)
			write(`UPDATE "oauthResource" SET "disabled"=? WHERE "identifier"='urn:audit'`, false)
			if status, body := exchange(raw); status != 200 {
				t.Fatal("the code was spent by a refused redemption", status, body)
			}
			refused(code("reports", map[string]any{"resource": []string{"urn:loose"}}))
			// With the jwt plugin and no OpaqueResourceTokens, the access
			// token is an at+jwt for the resources and UserInfo, not stored,
			// whose hash the ID token carries; UserInfo and introspection
			// accept it, also after its refresh token is revoked.
			h = newHost(false)
			status, body = exchange(code("openid reports offline_access", map[string]any{"resource": []string{"urn:reports"}}))
			if status != 200 {
				t.Fatal("the signed exchange failed", status, body)
			}
			jwtAccess := body["access_token"].(string)
			claims, err := h.VerifyJWT(ctx, jwtAccess, auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:reports", Subject: "owner"})
			must(err)
			header, err := base64.RawURLEncoding.DecodeString(strings.Split(jwtAccess, ".")[0])
			must(err)
			aud, _ := claims["aud"].([]any)
			if !strings.Contains(string(header), `"typ":"at+jwt"`) || len(aud) != 2 || aud[0] != "urn:reports" || aud[1] != userInfo || claims["client_id"] != "app" ||
				claims["azp"] != "app" || claims["scope"] != "openid reports offline_access" || claims["sid"] != "sid" || claims["jti"] == nil || body["expires_in"] != float64(120) {
				t.Fatal("the signed access token had the wrong claims", string(header), claims, body)
			}
			var signedRows int
			jwtDigest := sha256.Sum256([]byte(jwtAccess))
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthAccessToken" WHERE "token"=?`), base64.RawURLEncoding.EncodeToString(jwtDigest[:])).Scan(&signedRows))
			if signedRows != 0 {
				t.Fatal("a signed access token was stored")
			}
			idParts := strings.Split(body["id_token"].(string), ".")
			idPayload, err := base64.RawURLEncoding.DecodeString(idParts[1])
			must(err)
			idHeader, err := base64.RawURLEncoding.DecodeString(idParts[0])
			must(err)
			var idClaims map[string]any
			must(json.Unmarshal(idPayload, &idClaims))
			var atHash []byte
			if strings.Contains(string(idHeader), `"EdDSA"`) || strings.Contains(string(idHeader), `"ES512"`) {
				sum := sha512.Sum512([]byte(jwtAccess))
				atHash = sum[:32]
			} else {
				sum := sha256.Sum256([]byte(jwtAccess))
				atHash = sum[:16]
			}
			if idClaims["at_hash"] != base64.RawURLEncoding.EncodeToString(atHash) {
				t.Fatal("the ID token's at_hash did not cover the signed access token", idClaims["at_hash"])
			}
			call := func(req *http.Request) (int, map[string]any) {
				t.Helper()
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var reply map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &reply)
				return out.Code, reply
			}
			profileReq := httptest.NewRequest("GET", origin+"/api/auth/oauth2/userinfo", nil)
			profileReq.Header.Set("Authorization", "Bearer "+jwtAccess)
			if status, profile := call(profileReq); status != 200 || profile["sub"] != "owner" {
				t.Fatal("UserInfo refused the signed access token", status, profile)
			}
			introspect := func(token string) bool {
				t.Helper()
				form := url.Values{"token": {token}, "client_id": {"app"}, "client_secret": {secret}}
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/introspect", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				_, reply := call(req)
				return reply["active"] == true
			}
			status, body = rotate(body["refresh_token"].(string))
			if status != 200 || len(strings.Split(body["access_token"].(string), ".")) != 3 || !introspect(body["access_token"].(string)) {
				t.Fatal("a signed refresh did not give an active at+jwt", status, body)
			}
			// Revoking a refresh token marks it revoked and deletes the opaque
			// access tokens issued from it, while a signed one stays active.
			var refreshID string
			refreshDigest := sha256.Sum256([]byte(body["refresh_token"].(string)))
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "id" FROM "oauthRefreshToken" WHERE "token"=?`), base64.RawURLEncoding.EncodeToString(refreshDigest[:])).Scan(&refreshID))
			linkedDigest := sha256.Sum256([]byte("linked-opaque-token"))
			write(`INSERT INTO "oauthAccessToken" ("id","token","clientId","sessionId","userId","refreshId","scopes","createdAt","expiresAt") VALUES ('linked-opaque',?,'app','sid','owner',?,?,?,?)`,
				base64.RawURLEncoding.EncodeToString(linkedDigest[:]), refreshID, `["reports"]`, s.date(now), s.date(now.Add(time.Hour)))
			if !introspect("linked-opaque-token") {
				t.Fatal("the linked opaque token was not active before the revocation")
			}
			revokeForm := url.Values{"token": {body["refresh_token"].(string)}, "client_id": {"app"}, "client_secret": {secret}}
			revokeReq := httptest.NewRequest("POST", origin+"/api/auth/oauth2/revoke", strings.NewReader(revokeForm.Encode()))
			revokeReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if status, reply := call(revokeReq); status != 200 || !introspect(body["access_token"].(string)) {
				t.Fatal("revoking the refresh token deactivated its signed access token", status, reply)
			}
			var revokedAt sql.NullTime
			var linked int
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "revoked" FROM "oauthRefreshToken" WHERE "id"=?`), refreshID).Scan(&revokedAt))
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthAccessToken" WHERE "id"='linked-opaque'`)).Scan(&linked))
			if !revokedAt.Valid || linked != 0 || introspect("linked-opaque-token") {
				t.Fatal("revoking the refresh token did not mark it and delete its opaque access tokens", revokedAt, linked)
			}
			// Without a named or bound resource the access token is opaque and
			// stored, with no audience, for a code and for client credentials;
			// one resource gives an at+jwt whose aud is that identifier.
			post := func(path string, form url.Values, basic bool) (int, map[string]any) {
				t.Helper()
				if basic {
					form.Del("client_secret")
				}
				req := httptest.NewRequest("POST", origin+"/api/auth"+path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if basic {
					req.SetBasicAuth("app", secret)
				}
				return call(req)
			}
			inspect := func(token string) map[string]any {
				t.Helper()
				_, reply := post("/oauth2/introspect", url.Values{"token": {token}, "client_id": {"app"}, "client_secret": {secret}}, false)
				return reply
			}
			status, body = exchange(code("reports", map[string]any{"resource": []string{}}))
			if bare := body["access_token"].(string); status != 200 || strings.Count(bare, ".") == 2 || stored("oauthAccessToken", "scopes", bare) == "" || inspect(bare)["active"] != true || inspect(bare)["aud"] != nil {
				t.Fatal("a code without a resource did not get an opaque token without an audience", status, body)
			}
			machine := url.Values{"grant_type": {"client_credentials"}, "client_id": {"app"}, "client_secret": {secret}, "scope": {"reports"}}
			status, body = post("/oauth2/token", machine, false)
			if bare := body["access_token"].(string); status != 200 || strings.Count(bare, ".") == 2 || stored("oauthAccessToken", "scopes", bare) == "" || inspect(bare)["active"] != true || inspect(bare)["aud"] != nil {
				t.Fatal("client credentials without a resource did not get an opaque token", status, body)
			}
			machine.Set("resource", "urn:audit")
			status, body = post("/oauth2/token", machine, false)
			if status != 200 {
				t.Fatal("client credentials for a resource failed", status, body)
			}
			audited, err := h.VerifyJWT(ctx, body["access_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:audit"})
			if err != nil || audited["aud"] != "urn:audit" {
				t.Fatal("client credentials for one resource did not get an at+jwt for it", err, audited)
			}
			// The secret is accepted only the way the client registered it.
			basicCode := code("reports", map[string]any{"resource": []string{"urn:reports"}})
			if status, reply := post("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {basicCode}, "code_verifier": {verifier}}, true); status != 401 || reply["error"] != "invalid_client" {
				t.Fatal("a client_secret_post client authenticated with Basic", status, reply)
			}
			if status, reply := exchange(basicCode); status != 200 {
				t.Fatal("a refused authentication spent the code", status, reply)
			}
			// A host without the jwt plugin issues opaque tokens for a resource.
			plain, err := op.New(op.Options{Scopes: []string{"openid", "reports", "billing", "offline_access"}})
			must(err)
			signed := h
			h, err = auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("c", 40), Store: s, Plugins: []auth.Plugin{plain}, RateLimit: new(bool)})
			must(err)
			status, body = exchange(code("reports", map[string]any{"resource": []string{"urn:reports"}}))
			if status != 200 || strings.Count(body["access_token"].(string), ".") == 2 || !sameJSON(stored("oauthAccessToken", "resources", body["access_token"].(string)), `["urn:reports"]`) {
				t.Fatal("a host without the jwt plugin signed a resource token", status, body)
			}
			h = signed
			// Authorization refuses a resource the client is not linked to,
			// until the resource manager links it.
			const redirect = "https://app.example.test/cb"
			write(`UPDATE "oauthClient" SET "redirectUris"=? WHERE "clientId"='app'`, `["`+redirect+`"]`)
			authorizeLoose := func() *url.URL {
				t.Helper()
				q := url.Values{"client_id": {"app"}, "response_type": {"code"}, "redirect_uri": {redirect}, "scope": {"reports"}, "state": {"s"},
					"resource": {"urn:loose"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
				req := httptest.NewRequest("GET", origin+"/api/auth/oauth2/authorize?"+q.Encode(), nil)
				req.AddCookie(h.SessionCookie("browser", true))
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				u, err := url.Parse(out.Header().Get("Location"))
				must(err)
				return u
			}
			if u := authorizeLoose(); u.Host != "app.example.test" || u.Query().Get("error") != "invalid_target" || u.Query().Get("state") != "s" || u.Query().Get("iss") != h.OAuthIssuer() {
				t.Fatal("authorization accepted an unlinked resource", u)
			}
			resources, err := op.NewResourceManager(h, s, op.ResourceManagerOptions{})
			must(err)
			_, err = resources.Link(ctx, http.Header{"Cookie": {h.SessionCookie("browser", true).String()}}, "urn:loose", "app")
			must(err)
			// The request now passes the resource check and asks for consent.
			if u := authorizeLoose(); u.Query().Get("error") != "consent_required" {
				t.Fatal("a linked resource was refused at authorization", u)
			}
			write(`DELETE FROM "oauthClientResource" WHERE "resourceId"='urn:loose'`)
			write(`UPDATE "oauthClient" SET "redirectUris"=? WHERE "clientId"='app'`, `[]`)
			// Scopes narrow to what every requested resource allows; one
			// without allowedScopes does not restrict.
			for _, pair := range [][]string{{"urn:reports", "urn:narrow"}, {"urn:audit", "urn:narrow"}} {
				if status, body := exchange(code("reports offline_access", map[string]any{"resource": pair})); status != 200 || body["scope"] != "reports" {
					t.Fatal("the scopes were not the resources' intersection", pair, status, body)
				}
			}
			// Resources that pin different signing algorithms cannot share a token.
			write(`UPDATE "oauthResource" SET "signingAlgorithm"='RS256' WHERE "id"='urn:reports'`)
			write(`UPDATE "oauthResource" SET "signingAlgorithm"='EdDSA' WHERE "id"='urn:audit'`)
			if status, body := exchange(code("reports", map[string]any{"resource": []string{"urn:reports", "urn:audit"}})); status != 400 || body["error"] != "invalid_request" ||
				body["error_description"] != "requested resources require conflicting signing algorithms" {
				t.Fatal("conflicting signing algorithms were accepted", status, body)
			}
			// One pinned resource beside an unpinned one decides the whole
			// token's algorithm; different key IDs conflict like algorithms.
			write(`UPDATE "oauthResource" SET "signingAlgorithm"=NULL WHERE "id"='urn:audit'`)
			pinnedStatus, pinnedBody := exchange(code("reports", map[string]any{"resource": []string{"urn:reports", "urn:audit"}}))
			if pinnedStatus != 200 {
				t.Fatal("a pinned resource beside an unpinned one was refused", pinnedStatus, pinnedBody)
			}
			pinnedHeader, err := base64.RawURLEncoding.DecodeString(strings.Split(pinnedBody["access_token"].(string), ".")[0])
			must(err)
			if !strings.Contains(string(pinnedHeader), `"alg":"RS256"`) {
				t.Fatal("the pinned algorithm did not sign the whole token", string(pinnedHeader))
			}
			write(`UPDATE "oauthResource" SET "signingAlgorithm"=NULL WHERE "id"='urn:reports'`)
			write(`UPDATE "oauthResource" SET "signingKeyId"='first' WHERE "id"='urn:reports'`)
			write(`UPDATE "oauthResource" SET "signingKeyId"='second' WHERE "id"='urn:audit'`)
			if status, body := exchange(code("reports", map[string]any{"resource": []string{"urn:reports", "urn:audit"}})); status != 400 || body["error"] != "invalid_request" ||
				body["error_description"] != "requested resources require conflicting signing keys" {
				t.Fatal("conflicting signing keys were accepted", status, body)
			}
			// A key ID pinned on one resource picks the key for the whole token,
			// and resources pinning the same algorithm or key share a token.
			var pinned struct{ Kid string }
			must(json.Unmarshal(pinnedHeader, &pinned))
			write(`UPDATE "oauthResource" SET "signingKeyId"=NULL WHERE "id"='urn:audit'`)
			write(`UPDATE "oauthResource" SET "signingKeyId"=? WHERE "id"='urn:reports'`, pinned.Kid)
			kidStatus, kidBody := exchange(code("reports", map[string]any{"resource": []string{"urn:reports", "urn:audit"}}))
			if kidStatus != 200 {
				t.Fatal("a key pin beside an unpinned resource was refused", kidStatus, kidBody)
			}
			kidHeader, err := base64.RawURLEncoding.DecodeString(strings.Split(kidBody["access_token"].(string), ".")[0])
			must(err)
			if !strings.Contains(string(kidHeader), `"kid":"`+pinned.Kid+`"`) {
				t.Fatal("the pinned key did not sign the whole token", string(kidHeader))
			}
			write(`UPDATE "oauthResource" SET "signingKeyId"=?,"signingAlgorithm"='RS256' WHERE "id" IN ('urn:reports','urn:audit')`, pinned.Kid)
			if status, body := exchange(code("reports", map[string]any{"resource": []string{"urn:reports", "urn:audit"}})); status != 200 {
				t.Fatal("resources with the same pins were refused", status, body)
			}
			write(`UPDATE "oauthResource" SET "signingKeyId"=NULL WHERE "id" IN ('urn:reports','urn:audit')`)
			write(`UPDATE "oauthResource" SET "signingAlgorithm"=NULL WHERE "id" IN ('urn:reports','urn:audit')`)
			if status, body := exchange(code("reports", map[string]any{"resource": []string{"urn:reports", "urn:audit"}})); status != 200 {
				t.Fatal("resources without conflicting pins were refused", status, body)
			}
			// A deleted resource's opaque tokens become inactive, while a signed
			// token still verifies by the key set and introspects inactive.
			signedStatus, signedBody := exchange(code("reports", map[string]any{"resource": []string{"urn:audit"}}))
			h = newHost(true)
			opaqueStatus, opaqueBody := exchange(code("reports", map[string]any{"resource": []string{"urn:audit"}}))
			h = signed
			if signedStatus != 200 || opaqueStatus != 200 {
				t.Fatal("the urn:audit tokens were not issued", signedBody, opaqueBody)
			}
			write(`DELETE FROM "oauthClientResource" WHERE "resourceId"='urn:audit'`)
			write(`DELETE FROM "oauthResource" WHERE "id"='urn:audit'`)
			if inspect(opaqueBody["access_token"].(string))["active"] != false || inspect(signedBody["access_token"].(string))["active"] != false {
				t.Fatal("a deleted resource's tokens stayed active at introspection")
			}
			if _, err := h.VerifyJWT(ctx, signedBody["access_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:audit"}); err != nil {
				t.Fatal("a deleted resource's signed token no longer verified by the key set", err)
			}
			write(`INSERT INTO "oauthResource" ("id","identifier","name") VALUES ('urn:audit','urn:audit','urn:audit')`)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link-urn:audit','urn:audit','app')`)
			// A resource's customClaims reach every token for it, above the
			// host's claims and below the issuer's; an edit shows on an opaque
			// token at introspection while a signed one keeps its value.
			reserved := []string{"iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "auth_time", "acr", "amr", "cnf"}
			forged := map[string]any{"tier": "reports"}
			for _, name := range reserved {
				forged[name] = "forged"
			}
			forgedClaims, err := json.Marshal(forged)
			must(err)
			write(`UPDATE "oauthResource" SET "customClaims"=? WHERE "id"='urn:reports'`, string(forgedClaims))
			claimsHost := func(opaque bool) *auth.Auth {
				t.Helper()
				p, err := op.New(op.Options{Scopes: []string{"openid", "reports", "billing", "offline_access"}, Tokens: op.TokenOptions{OpaqueResourceTokens: opaque,
					CustomAccessTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
						return map[string]any{"tier": "host", "hostonly": 1}, nil
					}}})
				must(err)
				signing, err := auth.NewJWT(auth.JWTOptions{})
				must(err)
				h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("c", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: new(bool)})
				must(err)
				return h
			}
			type minted struct {
				opaque      bool
				token, kind string
			}
			var tokens []minted
			for _, opaque := range []bool{true, false} {
				h = claimsHost(opaque)
				status, body := exchange(code("reports offline_access", map[string]any{"resource": []string{"urn:reports"}}))
				machineStatus, machineBody := post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"app"}, "client_secret": {secret}, "scope": {"reports"}, "resource": {"urn:reports"}}, false)
				if status != 200 || machineStatus != 200 {
					t.Fatal("the claim tokens were not issued", body, machineBody)
				}
				refreshStatus, refreshed := rotate(body["refresh_token"].(string))
				if refreshStatus != 200 {
					t.Fatal("the claim token did not refresh", refreshed)
				}
				tokens = append(tokens, minted{opaque, body["access_token"].(string), "code"}, minted{opaque, machineBody["access_token"].(string), "client_credentials"},
					minted{opaque, refreshed["access_token"].(string), "refresh_token"})
			}
			claimsOf := func(m minted) map[string]any {
				t.Helper()
				h = claimsHost(m.opaque)
				if m.opaque {
					return inspect(m.token)
				}
				claims, err := h.VerifyJWT(ctx, m.token, auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:reports"})
				must(err)
				return claims
			}
			for _, m := range tokens {
				c := claimsOf(m)
				if c["tier"] != "reports" || c["hostonly"] != float64(1) || c["client_id"] != "app" || !strings.Contains(fmt.Sprint(c["scope"]), "reports") {
					t.Fatal("the resource's claims were not merged above the host's and below the issuer's", m.kind, m.opaque, c)
				}
				// Every reserved claim is the issuer's or absent, never the resource's.
				for _, name := range reserved {
					if strings.Contains(fmt.Sprint(c[name]), "forged") {
						t.Fatal("a resource set a reserved claim", name, m.kind, m.opaque, c)
					}
				}
			}
			write(`UPDATE "oauthResource" SET "customClaims"=? WHERE "id"='urn:reports'`, `{"tier":"edited"}`)
			for _, m := range tokens {
				want := "reports"
				if m.opaque {
					want = "edited"
				}
				if c := claimsOf(m); c["tier"] != want {
					t.Fatal("an edited claim did not show as expected", m.kind, m.opaque, c["tier"])
				}
			}
			write(`UPDATE "oauthResource" SET "customClaims"=NULL WHERE "id"='urn:reports'`)
			h = signed
			// A pairwise client's signed access token keeps the account ID as
			// sub, so resource servers can find the user; its ID token
			// carries the pairwise subject.
			paired, err := op.New(op.Options{Scopes: []string{"openid", "reports", "billing", "offline_access"}, PairwiseSecret: strings.Repeat("p", 32)})
			must(err)
			pairedSigning, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			off := false
			h, err = auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("c", 40), Store: s, Plugins: []auth.Plugin{paired, pairedSigning}, RateLimit: &off})
			must(err)
			write(`UPDATE "oauthClient" SET "subjectType"='pairwise',"redirectUris"=? WHERE "clientId"='app'`, `["https://sector.example.test/return"]`)
			status, body = exchange(code("openid reports", map[string]any{"resource": []string{"urn:reports"}}))
			if status != 200 {
				t.Fatal("the pairwise exchange failed", status, body)
			}
			if _, err := h.VerifyJWT(ctx, body["access_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:reports", Subject: "owner"}); err != nil {
				t.Fatal("a pairwise client's access token did not keep the account ID:", err)
			}
			pairedID, err := h.VerifyJWT(ctx, body["id_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "app"})
			must(err)
			if pairedID["sub"] == "owner" || pairedID["sub"] == "" {
				t.Fatal("the pairwise ID token carried", pairedID["sub"])
			}
			write(`UPDATE "oauthClient" SET "subjectType"=NULL,"redirectUris"=? WHERE "clientId"='app'`, `[]`)
			h = newHost(true)
			// A code without resources may name any linked resource, and a
			// legacy query.resource is read.
			if status, body := exchange(code("reports", map[string]any{"resource": []string{}}), "urn:audit"); status != 200 ||
				!sameJSON(stored("oauthAccessToken", "resources", body["access_token"].(string)), `["urn:audit"]`) {
				t.Fatal("a code without resources could not name one", status, body)
			}
			if status, body := exchange(code("reports", map[string]any{"legacy": "urn:audit"})); status != 200 ||
				!sameJSON(stored("oauthAccessToken", "resources", body["access_token"].(string)), `["urn:audit"]`) {
				t.Fatal("a legacy query.resource was not read", status, body)
			}
			// AllowUnlinkedResources admits an unlinked resource at the code
			// exchange and at refresh.
			h = newHost(true, true)
			status, body = exchange(code("reports offline_access", map[string]any{"resource": []string{"urn:loose"}}))
			if status != 200 {
				t.Fatal("an allowed unlinked resource was refused at the exchange", status, body)
			}
			if status, reply := rotate(body["refresh_token"].(string)); status != 200 {
				t.Fatal("an allowed unlinked resource was refused at refresh", status, reply)
			}
			// A resource that narrows away offline_access still gets the code a
			// refresh token, bound to the session, as in another runtime.
			h = newHost(true)
			status, body = exchange(code("reports offline_access", map[string]any{"resource": []string{"urn:narrow"}}))
			if status != 200 || body["scope"] != "reports" || body["refresh_token"] == nil || !sameJSON(stored("oauthRefreshToken", "scopes", body["refresh_token"].(string)), `["reports"]`) {
				t.Fatal("a narrowing resource dropped the refresh token", status, body)
			}
			bound := body["refresh_token"].(string)
			if status, reply := rotate(bound); status != 200 || reply["refresh_token"] != nil {
				t.Fatal("a session-bound refresh token did not refresh without rotating", status, reply)
			}
			write(`DELETE FROM "session" WHERE "id"='sid'`)
			if status, reply := rotate(bound); status != 400 || reply["error"] != "invalid_grant" {
				t.Fatal("a session-bound refresh token outlived its session", status, reply)
			}
		})
	}
}
