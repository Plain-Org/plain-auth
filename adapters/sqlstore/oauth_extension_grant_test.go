package sqlstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
	jose "github.com/go-jose/go-jose/v4"
)

// An extension grant: registration and discovery accept its grant type, the
// token endpoint hands it the request before reading credentials, and its
// handler authenticates the client through the provider API, which checks
// the credentials, the registered scopes and the client's grant types,
// looks clients up and hashes tokens. Its response keeps the standard
// members over its added fields.
func TestExtensionGrantDispatch(t *testing.T) {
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
			const grant = "urn:test:grant"
			var lookups []*op.ClientDetails
			var authenticated op.AuthenticatedClient
			var hashed, codeHashed, emptyCode string
			// refusedStatus is the status of the error AuthenticateClient returned.
			var refusedStatus int
			handler := func(in op.GrantInput) (op.TokenResponse, error) {
				if in.GrantType != grant || in.Form.Get("grant_type") != grant {
					t.Error("the handler did not get its grant", in.GrantType)
				}
				client, err := in.Provider.AuthenticateClient(op.ClientAuthenticationRequest{Scopes: strings.Fields(in.Form.Get("scope")), AllowPublic: in.Form.Get("public") == "yes"})
				if err != nil {
					var problem *auth.OAuthError
					if errors.As(err, &problem) {
						refusedStatus = problem.Status
					}
					return op.TokenResponse{}, err
				}
				found, err := in.Provider.Client(client.ClientID)
				if err != nil {
					return op.TokenResponse{}, err
				}
				missing, err := in.Provider.Client("unknown")
				if err != nil {
					return op.TokenResponse{}, err
				}
				lookups, authenticated = []*op.ClientDetails{found, missing}, client
				if hashed, err = in.Provider.HashToken("refresh-value", op.StoredRefreshToken); err != nil {
					return op.TokenResponse{}, err
				}
				if codeHashed, err = in.Provider.HashToken("code-value", op.StoredAuthorizationCode); err != nil {
					return op.TokenResponse{}, err
				}
				if emptyCode, err = in.Provider.HashToken("", op.StoredAuthorizationCode); err != nil {
					return op.TokenResponse{}, err
				}
				return op.TokenResponse{AccessToken: "minted-" + client.ClientID, TokenType: "Bearer", ExpiresIn: 60, Scope: in.Form.Get("scope"),
					Fields: map[string]any{"tenant": "acme", "access_token": "replaced", "method": client.Method}}, nil
			}
			const assertionType = "urn:test:grant-assertion"
			strategy := op.ClientAuthenticationStrategy{AssertionTypes: []string{assertionType}, Authenticate: func(_ context.Context, in op.ClientAuthenticationInput) (op.ClientAuthenticationResult, error) {
				id, _ := strings.CutPrefix(in.Assertion, "assertion:")
				return op.ClientAuthenticationResult{ClientID: id, Confirmation: &op.Confirmation{JKT: "strategy-key"}}, nil
			}}
			p, err := op.New(op.Options{Scopes: []string{"reports", "billing"}, Registration: op.RegistrationOptions{Enabled: true},
				Tokens:           op.TokenOptions{HashAuthorizationCode: func(_ context.Context, raw string) (string, error) { return "code:" + raw, nil }},
				Extensions:       []op.Extension{{Grants: map[string]op.GrantHandler{grant: handler}, ClientAuthentication: map[string]op.ClientAuthenticationStrategy{"assertion": strategy}}},
				ClientPrivileges: func(context.Context, op.ClientAccess) (bool, error) { return true, nil }})
			must(err)
			const origin = "https://grant.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("g", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			_, err = owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@grant.test", Password: "local grant password"})
			must(err)
			// Registration accepts the extension grant and refuses an unknown one.
			registered, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{grant}, Scope: "reports"})
			must(err)
			if !slices.Equal(registered.GrantTypes, []string{grant}) || registered.ClientSecret == "" {
				t.Fatal("the extension grant was not registered", registered)
			}
			if _, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"urn:test:unknown"}}); err == nil {
				t.Fatal("an unknown grant type was registered")
			}
			// Dynamic registration keeps the extension grant among those asked for.
			dynamic, err := owner.RegisterOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{grant, "urn:test:unknown"}})
			must(err)
			if !slices.Equal(dynamic.GrantTypes, []string{grant}) {
				t.Fatal("dynamic registration did not keep the extension grant", dynamic.GrantTypes)
			}
			public, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{grant}, TokenEndpointAuthMethod: "none"})
			must(err)
			other, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}})
			must(err)
			post := func(form url.Values, user, password string) (int, map[string]any, http.Header) {
				t.Helper()
				form.Set("grant_type", grant)
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if user != "" {
					req.SetBasicAuth(user, password)
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body, out.Header()
			}
			id, secret := registered.ClientID, registered.ClientSecret
			status, body, header := post(url.Values{"scope": {"reports"}}, id, secret)
			if status != 200 || body["access_token"] != "minted-"+id || body["tenant"] != "acme" || body["method"] != "client_secret_basic" || header.Get("Cache-Control") != "no-store" {
				t.Fatal("the extension grant did not answer", status, body, header)
			}
			if lookups[0] == nil || lookups[0].ClientID != id || lookups[1] != nil {
				t.Fatal("the provider's client lookup was wrong", lookups)
			}
			if authenticated.ClientID != id || authenticated.Client.Scope == nil || *authenticated.Client.Scope != "reports" || !slices.Equal(authenticated.Client.GrantTypes, []string{grant}) {
				t.Fatal("AuthenticateClient did not return the registration", authenticated)
			}
			sum := sha256.Sum256([]byte("refresh-value"))
			if hashed != base64.RawURLEncoding.EncodeToString(sum[:]) {
				t.Fatal("HashToken did not return the stored form", hashed)
			}
			// An authorization code hashes to its verification identifier.
			if codeHashed != "code:code-value" || emptyCode != "" {
				t.Fatal("HashToken did not return a code's identifier", codeHashed, emptyCode)
			}
			refusal := func(status int, body map[string]any, code, description string) {
				t.Helper()
				if body["error"] != code || body["error_description"] != description {
					t.Fatal("wanted", code, description, "got", status, body)
				}
			}
			status, body, header = post(url.Values{}, id, "wrong")
			refusal(status, body, "invalid_client", "invalid client_secret")
			if status != 401 || !strings.HasPrefix(header.Get("WWW-Authenticate"), "Basic") || refusedStatus != 401 {
				t.Fatal("a wrong secret was not challenged", status, header, refusedStatus)
			}
			status, body, _ = post(url.Values{"client_id": {id}}, "", "")
			refusal(status, body, "invalid_client", "Missing required client credentials")
			status, body, _ = post(url.Values{}, "", "")
			refusal(status, body, "invalid_request", "Missing required client_id")
			// Requested scopes must be in the client's list, every one of them;
			// a client without a list allows any, and no scope always passes.
			status, body, _ = post(url.Values{"scope": {"billing"}}, id, secret)
			refusal(status, body, "invalid_scope", "client does not allow scope billing")
			status, body, _ = post(url.Values{"scope": {"reports billing"}}, id, secret)
			refusal(status, body, "invalid_scope", "client does not allow scope billing")
			if status, body, _ := post(url.Values{}, id, secret); status != 200 || body["access_token"] != "minted-"+id {
				t.Fatal("a request without a scope was refused", status, body)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "scopes"=NULL WHERE "clientId"=?`), id)
			must(err)
			if status, body, _ := post(url.Values{"scope": {"reports billing"}}, id, secret); status != 200 || body["access_token"] != "minted-"+id {
				t.Fatal("a client without a scope list was limited", status, body)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "scopes"=? WHERE "clientId"=?`), `["reports"]`, id)
			must(err)
			status, body, _ = post(url.Values{}, other.ClientID, other.ClientSecret)
			refusal(status, body, "unauthorized_client", "client is not authorized to use grant type "+grant)
			// A public client needs the handler's AllowPublic.
			status, body, _ = post(url.Values{"client_id": {public.ClientID}}, "", "")
			refusal(status, body, "invalid_client", "Missing required client credentials")
			if status, body, _ := post(url.Values{"client_id": {public.ClientID}, "public": {"yes"}}, "", ""); status != 200 || body["method"] != "none" {
				t.Fatal("a public client was refused with AllowPublic", status, body)
			}
			// A strategy's confirmation reaches the handler.
			asserted, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{grant}, TokenEndpointAuthMethod: "assertion"})
			must(err)
			status, body, _ = post(url.Values{"client_assertion_type": {assertionType}, "client_assertion": {"assertion:" + asserted.ClientID}}, "", "")
			if status != 200 || body["method"] != "assertion" || authenticated.Confirmation == nil || authenticated.Confirmation.JKT != "strategy-key" {
				t.Fatal("the strategy's confirmation did not reach the handler", status, body, authenticated.Confirmation)
			}
			// Discovery lists the grant; an unknown grant is unsupported.
			doc, err := op.GetAuthorizationServerConfig(h)
			must(err)
			if !slices.Contains(doc.GrantTypesSupported, grant) {
				t.Fatal("discovery did not list the extension grant", doc.GrantTypesSupported)
			}
			form := url.Values{"grant_type": {"urn:test:unknown"}}
			req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != 400 || !strings.Contains(out.Body.String(), "unsupported_grant_type") {
				t.Fatal("an unknown grant was not unsupported", out.Code, out.Body.String())
			}
		})
	}
}

// IssueTokens mints a client token for an extension grant: opaque without
// resources, bound by a given confirmation or a DPoP proof, refused for a
// client that requires DPoP without a key, and a signed at+jwt for a
// resource, whose policy narrows the scopes and caps the lifetime, with the
// grant's claims above the extensions' and below the host's and the
// resource's. Response fields keep the standard members; a client disabled
// after AuthenticateClient gets no token.
func TestExtensionGrantClientTokens(t *testing.T) {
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
			const grant = "urn:test:client"
			secret := "client-token-secret"
			digest := sha256.Sum256([]byte(secret))
			for _, id := range []string{"app", "strict", "plain", "off"} {
				grants := `["` + grant + `"]`
				if id == "plain" {
					grants = `["client_credentials"]`
				}
				write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","grantTypes","dpopBoundAccessTokens","disabled") VALUES (?,?,?,'client_secret_post','[]',?,?,?)`,
					id, id, base64.RawURLEncoding.EncodeToString(digest[:]), grants, id == "strict", id == "off")
			}
			// changePolicy edits the resource while the token is being signed.
			changePolicy := false
			write(`INSERT INTO "oauthResource" ("id","identifier","name","allowedScopes","accessTokenTtl","customClaims") VALUES ('api','urn:api','API',?,?,?)`, `["reports"]`, 120, `{"tier":"gold"}`)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link','urn:api','app')`)
			handler := func(in op.GrantInput) (op.TokenResponse, error) {
				// A handler may issue for a client it did not authenticate.
				client := op.AuthenticatedClient{ClientID: in.Form.Get("issuefor")}
				if client.ClientID == "" {
					var err error
					if client, err = in.Provider.AuthenticateClient(op.ClientAuthenticationRequest{}); err != nil {
						return op.TokenResponse{}, err
					}
				}
				if in.Form.Get("disable") == "yes" {
					write(`UPDATE "oauthClient" SET "disabled"=? WHERE "clientId"=?`, true, client.ClientID)
				}
				if in.Form.Get("rotate") == "yes" {
					write(`UPDATE "oauthClient" SET "clientSecret"=? WHERE "clientId"=?`, "rotated", client.ClientID)
				}
				params := op.TokenIssueParams{ClientID: client.ClientID, Scopes: strings.Fields(in.Form.Get("scope")), Resources: in.Form["resource"],
					AccessTokenClaims: map[string]any{"per": "issue", "client_id": "forged", "plugin": "issue", "iss": "forged", "scope": "forged", "cnf": "forged", "jti": "forged"},
					TokenResponse:     map[string]any{"tenant": "handler", "access_token": "replaced"}}
				if v := in.Form.Get("x5t"); v != "" {
					params.Confirmation = &op.Confirmation{X5TS256: v}
				}
				if v := in.Form.Get("jkt"); v != "" {
					params.Confirmation = &op.Confirmation{JKT: v}
				}
				switch in.Form.Get("invalid") {
				case "confirmation":
					params.Confirmation = &op.Confirmation{JKT: "a", X5TS256: "b"}
				case "resource":
					params.Resources = []string{"relative"}
				case "client":
					params.ClientID = ""
				}
				return in.Provider.IssueTokens(params)
			}
			p, err := op.New(op.Options{Scopes: []string{"reports", "billing"},
				Extensions: []op.Extension{{Grants: map[string]op.GrantHandler{grant: handler},
					AccessTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
						return map[string]any{"per": "extension", "ext": "yes"}, nil
					}}},
				Tokens: op.TokenOptions{
					CustomTokenResponseFields: func(_ context.Context, in op.TokenResponseInput) (map[string]any, error) {
						return map[string]any{"tenant": "custom", "grant": in.GrantType}, nil
					},
					CustomAccessTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
						if changePolicy {
							write(`UPDATE "oauthResource" SET "accessTokenTtl"=? WHERE "identifier"='urn:api'`, 60)
						}
						return map[string]any{"tier": "custom", "plugin": "yes"}, nil
					}}})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			const origin = "https://mint.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("m", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: &off})
			must(err)
			tokenURL := origin + "/api/auth/oauth2/token"
			call := func(path string, form url.Values, proof string) (int, map[string]any) {
				t.Helper()
				req := httptest.NewRequest("POST", origin+"/api/auth"+path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if proof != "" {
					req.Header.Set("DPoP", proof)
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body
			}
			mint := func(client string, extra url.Values, proof string) (int, map[string]any) {
				t.Helper()
				form := url.Values{"grant_type": {grant}, "client_id": {client}, "client_secret": {secret}}
				for k, v := range extra {
					form[k] = v
				}
				return call("/oauth2/token", form, proof)
			}
			introspect := func(token string) map[string]any {
				t.Helper()
				status, body := call("/oauth2/introspect", url.Values{"token": {token}, "client_id": {"app"}, "client_secret": {secret}}, "")
				if status != 200 || body["active"] != true {
					t.Fatal("the issued token did not introspect active", status, body)
				}
				return body
			}
			// An opaque client token.
			status, body := mint("app", url.Values{"scope": {"reports billing"}}, "")
			if status != 200 || body["token_type"] != "Bearer" || body["scope"] != "reports billing" || body["access_token"] == "replaced" ||
				body["tenant"] != "handler" || body["grant"] != grant || body["refresh_token"] != nil || body["id_token"] != nil {
				t.Fatal("the opaque client token was wrong", status, body)
			}
			if info := introspect(body["access_token"].(string)); info["client_id"] != "app" || info["cnf"] != nil || info["sub"] != nil {
				t.Fatal("the opaque client token introspected wrong", info)
			}
			// A certificate confirmation is kept; a DPoP key makes it DPoP.
			status, body = mint("app", url.Values{"scope": {"reports"}, "x5t": {"cert-thumbprint"}}, "")
			if info := introspect(body["access_token"].(string)); status != 200 || body["token_type"] != "Bearer" || !reflect.DeepEqual(info["cnf"], map[string]any{"x5t#S256": "cert-thumbprint"}) {
				t.Fatal("the certificate confirmation was not kept", status, body, info)
			}
			key := newDPoPKey(t)
			status, body = mint("app", url.Values{"scope": {"reports"}, "jkt": {key.thumb}}, "")
			if info := introspect(body["access_token"].(string)); status != 200 || body["token_type"] != "DPoP" || info["token_type"] != "DPoP" || !reflect.DeepEqual(info["cnf"], map[string]any{"jkt": key.thumb}) {
				t.Fatal("the DPoP confirmation was not kept", status, body, info)
			}
			status, body = mint("app", url.Values{"scope": {"reports"}}, key.proof(t, tokenURL))
			if info := introspect(body["access_token"].(string)); status != 200 || body["token_type"] != "DPoP" || !reflect.DeepEqual(info["cnf"], map[string]any{"jkt": key.thumb}) {
				t.Fatal("a DPoP proof did not bind the client token", status, body, info)
			}
			// A client that requires DPoP needs a key.
			if status, body := mint("strict", url.Values{"scope": {"reports"}, "x5t": {"cert-thumbprint"}}, ""); status != 400 || body["error"] != "invalid_dpop_proof" {
				t.Fatal("a DPoP-required client got an unbound token", status, body)
			}
			// A resource-targeted token is signed with the resource's policy.
			status, body = mint("app", url.Values{"scope": {"reports billing"}, "resource": {"urn:api"}, "x5t": {"cert-thumbprint"}}, "")
			if status != 200 || body["scope"] != "reports" || body["expires_in"] != float64(120) || body["token_type"] != "Bearer" {
				t.Fatal("the resource token was wrong", status, body)
			}
			parts := strings.Split(body["access_token"].(string), ".")
			if len(parts) != 3 {
				t.Fatal("the resource token was not signed", body["access_token"])
			}
			raw, err := base64.RawURLEncoding.DecodeString(parts[1])
			must(err)
			var claims map[string]any
			must(json.Unmarshal(raw, &claims))
			if claims["aud"] != "urn:api" || claims["sub"] != "app" || claims["client_id"] != "app" || claims["scope"] != "reports" || claims["iss"] != origin+"/api/auth" || claims["jti"] == "forged" ||
				claims["per"] != "issue" || claims["ext"] != "yes" || claims["plugin"] != "yes" || claims["tier"] != "gold" ||
				claims["exp"].(float64)-claims["iat"].(float64) != 120 || !reflect.DeepEqual(claims["cnf"], map[string]any{"x5t#S256": "cert-thumbprint"}) {
				t.Fatal("the resource token's claims were wrong", claims)
			}
			// Malformed parameters are refused.
			for invalid, want := range map[string]int{"confirmation": 500, "resource": 400, "client": 500} {
				if status, body := mint("app", url.Values{"scope": {"reports"}, "invalid": {invalid}}, ""); status != want || want == 400 && body["error_description"] != "requested resource relative is not configured" {
					t.Fatal("malformed issue parameters were accepted", invalid, status, body)
				}
			}
			// The registration is checked again at issuance.
			for _, c := range []struct {
				form              url.Values
				code, description string
			}{
				{url.Values{"issuefor": {"plain"}}, "unauthorized_client", "client is not authorized to use grant type " + grant},
				{url.Values{"issuefor": {"off"}}, "invalid_client", "client is disabled"},
				{url.Values{"rotate": {"yes"}}, "invalid_client", "invalid client_secret"},
			} {
				c.form.Set("scope", "reports")
				if status, body := mint("app", c.form, ""); status != 400 || body["error"] != c.code || body["error_description"] != c.description {
					t.Fatal("issuance did not check the registration again", c.form, status, body)
				}
			}
			write(`UPDATE "oauthClient" SET "clientSecret"=? WHERE "clientId"='app'`, base64.RawURLEncoding.EncodeToString(digest[:]))
			// A resource policy that changes while the token is signed refuses it.
			changePolicy = true
			status, body = mint("app", url.Values{"scope": {"reports"}, "resource": {"urn:api"}}, "")
			changePolicy = false
			write(`UPDATE "oauthResource" SET "accessTokenTtl"=? WHERE "identifier"='urn:api'`, 120)
			if status != 400 || body["error_description"] != "resource policy changed during issuance, retry the request" {
				t.Fatal("a changed resource policy was signed", status, body)
			}
			// A signed token for openid names UserInfo too.
			status, body = mint("app", url.Values{"scope": {"openid reports"}, "resource": {"urn:api"}}, "")
			if status != 200 {
				t.Fatal("the openid resource token was refused", status, body)
			}
			raw, err = base64.RawURLEncoding.DecodeString(strings.Split(body["access_token"].(string), ".")[1])
			must(err)
			must(json.Unmarshal(raw, &claims))
			if !reflect.DeepEqual(claims["aud"], []any{"urn:api", origin + "/api/auth/oauth2/userinfo"}) {
				t.Fatal("an openid client token did not name UserInfo", claims["aud"])
			}
			// A client disabled after authentication gets no token.
			count := func() int {
				t.Helper()
				var n int
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthAccessToken" WHERE "clientId"='app'`)).Scan(&n))
				return n
			}
			before := count()
			if status, body := mint("app", url.Values{"scope": {"reports"}, "disable": {"yes"}}, ""); status != 400 || body["error"] != "invalid_client" || body["error_description"] != "client is disabled" {
				t.Fatal("a disabled client got a token", status, body)
			}
			if count() != before {
				t.Fatal("a refused issuance stored a token")
			}
			// A record cannot carry two bindings.
			err = s.WithMachineResources(ctx, "strict", nil, func(op.MachineClient, map[string]op.MachineResource) (*op.ResourceMachineTokenRecord, error) {
				return &op.ResourceMachineTokenRecord{MachineTokenRecord: op.MachineTokenRecord{StoredToken: "x", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)},
					Thumbprint: "a", Confirmation: &op.Confirmation{JKT: "b"}}, nil
			})
			if err == nil {
				t.Fatal("a token with two bindings was stored")
			}
		})
	}
}

// IssueTokens with a user issues as a code exchange does without a code:
// an access token bound to the user and any live session of theirs, an ID
// token for openid with the grant's add-only claims, and a refresh token
// for offline_access when the client may refresh, which rotates through
// the refresh_token grant. A session that is another user's or expired, a
// missing user, and a user changed between the passes are refused. A
// resource gets a signed access token, which the ID token's at_hash covers.
func TestExtensionGrantUserTokens(t *testing.T) {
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
			start := now.Add(-time.Hour)
			for _, u := range []string{"owner", "someone"} {
				write(`INSERT INTO "user" ("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,?,?,?)`, u, u, u+"@example.test", true, s.date(now), s.date(now))
			}
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('sid','owner','a',?,?,?)`, s.date(start), s.date(now), s.date(now.Add(time.Hour)))
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('theirs','someone','b',?,?,?)`, s.date(now), s.date(now), s.date(now.Add(time.Hour)))
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('old','owner','c',?,?,?)`, s.date(start), s.date(start), s.date(now.Add(-time.Minute)))
			const grant = "urn:test:user"
			secret := "user-token-secret"
			digest := sha256.Sum256([]byte(secret))
			for id, grants := range map[string]string{"app": `["` + grant + `","refresh_token"]`, "noref": `["` + grant + `"]`, "strict": `["` + grant + `"]`} {
				write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","grantTypes","enableEndSession","dpopBoundAccessTokens") VALUES (?,?,?,'client_secret_post','[]',?,?,?)`,
					id, id, base64.RawURLEncoding.EncodeToString(digest[:]), grants, true, id == "strict")
			}
			write(`INSERT INTO "oauthResource" ("id","identifier","name","accessTokenTtl") VALUES ('api','urn:api','API',?)`, 120)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link','urn:api','app')`)
			// changeUser renames the user while the tokens are made.
			changeUser := false
			// hostProfile makes the host's ID token claims name the user.
			hostProfile := true
			// Every contributor tries each protocol claim the issuer owns.
			reserved := []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "nonce", "sid", "at_hash", "c_hash", "s_hash", "auth_time", "acr", "amr", "azp"}
			forging := func(claims map[string]any) map[string]any {
				for _, name := range reserved {
					claims[name] = "forged"
				}
				return claims
			}
			handler := func(in op.GrantInput) (op.TokenResponse, error) {
				client, err := in.Provider.AuthenticateClient(op.ClientAuthenticationRequest{})
				if err != nil {
					return op.TokenResponse{}, err
				}
				var authTime time.Time
				if v := in.Form.Get("auth_time"); v != "" {
					seconds, _ := strconv.ParseInt(v, 10, 64)
					authTime = time.Unix(seconds, 0)
				}
				params := op.TokenIssueParams{ClientID: client.ClientID, UserID: in.Form.Get("user"), SessionID: in.Form.Get("session"), Scopes: strings.Fields(in.Form.Get("scope")),
					ReferenceID: in.Form.Get("reference"), AuthTime: authTime,
					Resources: in.Form["resource"], Nonce: "n-1", RequestedUserInfoClaims: []string{"email", "bogus"},
					IDTokenClaims: forging(map[string]any{"shared": "issue", "grant_claim": "yes", "email": "forged", "name": "forged", "host": "issue", "family_name": "forged"})}
				if v := in.Form.Get("x5t"); v != "" {
					params.Confirmation = &op.Confirmation{X5TS256: v}
				}
				return in.Provider.IssueTokens(params)
			}
			p, err := op.New(op.Options{Scopes: []string{"openid", "email", "reports", "offline_access"},
				Extensions: []op.Extension{{Grants: map[string]op.GrantHandler{grant: handler},
					IDTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
						return forging(map[string]any{"shared": "extension", "wallet": "ext", "name": "forged", "email": "forged", "picture": "forged", "given_name": "forged", "email_verified": "forged"}), nil
					}}},
				Tokens: op.TokenOptions{CustomIDTokenClaims: func(context.Context, op.IDTokenClaimsInput) (map[string]any, error) {
					claims := map[string]any{"host": "custom"}
					if hostProfile {
						claims["name"], claims["email"] = "Custom", "custom@example.test"
					}
					return forging(claims), nil
				}, CustomTokenResponseFields: func(_ context.Context, in op.TokenResponseInput) (map[string]any, error) {
					if changeUser {
						write(`UPDATE "user" SET "name"=? WHERE "id"='owner'`, "Renamed")
					}
					return map[string]any{"grant": in.GrantType, "user": in.User.ID}, nil
				}}})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			const origin = "https://user.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("u", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: &off})
			must(err)
			tokenURL := origin + "/api/auth/oauth2/token"
			call := func(path string, form url.Values, proof string) (int, map[string]any) {
				t.Helper()
				req := httptest.NewRequest("POST", origin+"/api/auth"+path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if proof != "" {
					req.Header.Set("DPoP", proof)
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body
			}
			mint := func(client string, extra url.Values, proof string) (int, map[string]any) {
				t.Helper()
				form := url.Values{"grant_type": {grant}, "client_id": {client}, "client_secret": {secret}, "user": {"owner"}}
				for k, v := range extra {
					form[k] = v
				}
				return call("/oauth2/token", form, proof)
			}
			payload := func(token string) map[string]any {
				t.Helper()
				parts := strings.Split(token, ".")
				if len(parts) != 3 {
					t.Fatal("not a JWT", token)
				}
				raw, err := base64.RawURLEncoding.DecodeString(parts[1])
				must(err)
				var claims map[string]any
				must(json.Unmarshal(raw, &claims))
				return claims
			}
			row := func(table, token string) (user string, session, claims, confirmation *string) {
				t.Helper()
				digest := sha256.Sum256([]byte(token))
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "userId","sessionId","requestedUserInfoClaims","confirmation" FROM "`+table+`" WHERE "token"=?`), base64.RawURLEncoding.EncodeToString(digest[:])).Scan(&user, &session, &claims, &confirmation))
				return
			}
			// A session-bound user grant with every token.
			status, body := mint("app", url.Values{"session": {"sid"}, "scope": {"openid email reports offline_access"}}, "")
			if status != 200 || body["refresh_token"] == nil || body["id_token"] == nil || body["token_type"] != "Bearer" || body["grant"] != grant || body["user"] != "owner" {
				t.Fatal("the user grant was wrong", status, body)
			}
			id := payload(body["id_token"].(string))
			if id["iss"] != h.OAuthIssuer() || id["sub"] != "owner" || id["aud"] != "app" || id["nonce"] != "n-1" || id["sid"] != "sid" || id["auth_time"] != float64(start.Unix()) || id["acr"] != "0" ||
				id["shared"] != "issue" || id["wallet"] != "ext" || id["grant_claim"] != "yes" || id["at_hash"] == nil || id["host"] != "custom" {
				t.Fatal("the ID token's claims were wrong", id)
			}
			// Only the host's own claims may name profile or email claims; no
			// contributor sets a protocol claim.
			if id["name"] != "Custom" || id["email"] != "custom@example.test" {
				t.Fatal("the host's profile claims were not kept", id)
			}
			for _, name := range []string{"picture", "given_name", "family_name", "email_verified"} {
				if _, ok := id[name]; ok {
					t.Fatal("a contributor set a profile claim", name, id)
				}
			}
			for _, name := range reserved {
				if id[name] == "forged" {
					t.Fatal("a contributor set a protocol claim", name, id)
				}
			}
			// When the host names nobody, the contributors' profile and email
			// claims are still left out.
			hostProfile = false
			if status, again := mint("app", url.Values{"session": {"sid"}, "scope": {"openid email reports offline_access"}}, ""); status != 200 {
				t.Fatal("the user grant failed", status, again)
			} else {
				unnamed := payload(again["id_token"].(string))
				for _, name := range []string{"name", "email", "picture", "given_name", "family_name", "email_verified"} {
					if _, ok := unnamed[name]; ok {
						t.Fatal("a contributor set a profile or email claim", name, unnamed)
					}
				}
			}
			hostProfile = true
			user, session, claims, _ := row("oauthAccessToken", body["access_token"].(string))
			if user != "owner" || session == nil || *session != "sid" || claims == nil || !sameJSON(*claims, `["email"]`) {
				t.Fatal("the access token row was wrong", user, session, claims)
			}
			// A reference and an explicit authentication time are kept.
			at := start.Add(-time.Hour)
			status, body = mint("app", url.Values{"session": {"sid"}, "scope": {"openid reports offline_access"}, "reference": {"tenant-1"}, "auth_time": {strconv.FormatInt(at.Unix(), 10)}}, "")
			if status != 200 || payload(body["id_token"].(string))["auth_time"] != float64(at.Unix()) {
				t.Fatal("the explicit authentication time was not used", status, body)
			}
			for table, token := range map[string]string{"oauthAccessToken": body["access_token"].(string), "oauthRefreshToken": body["refresh_token"].(string)} {
				var reference *string
				digest := sha256.Sum256([]byte(token))
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "referenceId" FROM "`+table+`" WHERE "token"=?`), base64.RawURLEncoding.EncodeToString(digest[:])).Scan(&reference))
				if reference == nil || *reference != "tenant-1" {
					t.Fatal("the reference was not stored", table, reference)
				}
			}
			// The refresh token rotates through the refresh_token grant.
			if status, rotated := call("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "client_secret": {secret}, "refresh_token": {body["refresh_token"].(string)}}, ""); status != 200 || rotated["refresh_token"] == nil {
				t.Fatal("the grant's refresh token did not rotate", status, rotated)
			}
			// A client that may not refresh gets no refresh token, and a
			// grant without a session binds to none.
			status, body = mint("noref", url.Values{"scope": {"reports offline_access"}}, "")
			if status != 200 || body["refresh_token"] != nil || body["id_token"] != nil {
				t.Fatal("a client that may not refresh got a refresh token", status, body)
			}
			if _, session, _, _ := row("oauthAccessToken", body["access_token"].(string)); session != nil {
				t.Fatal("a grant without a session was bound to one", *session)
			}
			// A DPoP proof binds both tokens; a certificate confirmation is kept.
			key := newDPoPKey(t)
			status, body = mint("app", url.Values{"session": {"sid"}, "scope": {"reports offline_access"}}, key.proof(t, tokenURL))
			_, _, _, access := row("oauthAccessToken", body["access_token"].(string))
			_, _, _, refreshed := row("oauthRefreshToken", body["refresh_token"].(string))
			if status != 200 || body["token_type"] != "DPoP" || access == nil || refreshed == nil || !sameJSON(*access, `{"jkt":"`+key.thumb+`"}`) || !sameJSON(*refreshed, *access) {
				t.Fatal("the DPoP proof did not bind both tokens", status, body, access, refreshed)
			}
			status, body = mint("app", url.Values{"scope": {"reports"}, "x5t": {"cert"}}, "")
			if _, _, _, access := row("oauthAccessToken", body["access_token"].(string)); status != 200 || body["token_type"] != "Bearer" || access == nil || !sameJSON(*access, `{"x5t#S256":"cert"}`) {
				t.Fatal("the certificate confirmation was not kept", status, body, access)
			}
			// A client that requires DPoP needs a key.
			if status, body := mint("strict", url.Values{"scope": {"reports"}, "x5t": {"cert"}}, ""); status != 400 || body["error"] != "invalid_dpop_proof" {
				t.Fatal("a DPoP-required client got unbound user tokens", status, body)
			}
			// A resource gets a signed access token that is not stored,
			// covered by at_hash and carrying the confirmation.
			var stored, after int
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthAccessToken"`)).Scan(&stored))
			status, body = mint("app", url.Values{"session": {"sid"}, "scope": {"openid reports"}, "resource": {"urn:api"}, "x5t": {"cert"}}, "")
			if status != 200 || body["expires_in"] != float64(120) {
				t.Fatal("the resource grant was wrong", status, body)
			}
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthAccessToken"`)).Scan(&after))
			if after != stored {
				t.Fatal("the signed access token was stored")
			}
			signed := payload(body["access_token"].(string))
			if signed["sub"] != "owner" || signed["sid"] != "sid" || !reflect.DeepEqual(signed["aud"], []any{"urn:api", origin + "/api/auth/oauth2/userinfo"}) ||
				!reflect.DeepEqual(signed["cnf"], map[string]any{"x5t#S256": "cert"}) {
				t.Fatal("the signed access token was wrong", signed)
			}
			// The default EdDSA key hashes with SHA-512.
			sum := sha512.Sum512([]byte(body["access_token"].(string)))
			if payload(body["id_token"].(string))["at_hash"] != base64.RawURLEncoding.EncodeToString(sum[:32]) {
				t.Fatal("the ID token's at_hash did not cover the signed access token")
			}
			// Refusals.
			for _, c := range []struct {
				form              url.Values
				code, description string
			}{
				{url.Values{"session": {"theirs"}}, "invalid_request", "session no longer exists"},
				{url.Values{"session": {"old"}}, "invalid_request", "session no longer exists"},
				{url.Values{"user": {"missing"}}, "invalid_user", "missing user, user may have been deleted"},
			} {
				c.form.Set("scope", "reports")
				if status, body := mint("app", c.form, ""); status != 400 || body["error"] != c.code || body["error_description"] != c.description {
					t.Fatal("a user grant was not refused", c.form, status, body)
				}
			}
			changeUser = true
			status, body = mint("app", url.Values{"scope": {"reports"}}, "")
			changeUser = false
			if status != 400 || body["error_description"] != "grant changed during issuance, retry the request" {
				t.Fatal("a user changed during issuance was not refused", status, body)
			}
		})
	}
}

// ValidateAccessToken, inside an extension grant, sees an opaque or signed
// access token as the issuer does without a client, and as a client does at
// introspection with one: the issuer and a client linked to the token's
// resource see it active, another or an unregistered client inactive. A
// refresh token and an unknown token are inactive; RequireActiveAccessToken
// refuses inactive tokens with 401 invalid_token and a Bearer challenge. The
// subject is the account ID, and a DPoP token's key is returned without a
// proof.
func TestExtensionGrantValidateTokens(t *testing.T) {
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
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('sid','owner','a',?,?,?)`, s.date(now), s.date(now), s.date(now.Add(time.Hour)))
			const mintGrant, checkGrant = "urn:test:mint", "urn:test:check"
			secret := "validate-secret"
			digest := sha256.Sum256([]byte(secret))
			for _, id := range []string{"app", "linked", "stranger", "pairwise"} {
				subject := "public"
				if id == "pairwise" {
					subject = "pairwise"
				}
				write(`INSERT INTO "oauthClient" ("id","clientId","clientSecret","tokenEndpointAuthMethod","redirectUris","grantTypes","subjectType") VALUES (?,?,?,'client_secret_post',?,?,?)`,
					id, id, base64.RawURLEncoding.EncodeToString(digest[:]), `["https://`+id+`.example.test/cb"]`, `["`+mintGrant+`","refresh_token"]`, subject)
			}
			write(`INSERT INTO "oauthResource" ("id","identifier","name") VALUES ('api','urn:api','API')`)
			for _, id := range []string{"app", "linked", "pairwise"} {
				write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES (?,'urn:api',?)`, "link-"+id, id)
			}
			mint := func(in op.GrantInput) (op.TokenResponse, error) {
				client, err := in.Provider.AuthenticateClient(op.ClientAuthenticationRequest{})
				if err != nil {
					return op.TokenResponse{}, err
				}
				return in.Provider.IssueTokens(op.TokenIssueParams{ClientID: client.ClientID, UserID: "owner", SessionID: "sid", Scopes: strings.Fields(in.Form.Get("scope")), Resources: in.Form["resource"]})
			}
			check := func(in op.GrantInput) (op.TokenResponse, error) {
				validate := in.Provider.ValidateAccessToken
				if in.Form.Get("require") == "yes" {
					validate = in.Provider.RequireActiveAccessToken
				}
				payload, err := validate(in.Form.Get("token"), in.Form.Get("caller"))
				if err != nil {
					return op.TokenResponse{}, err
				}
				return op.TokenResponse{AccessToken: "checked", TokenType: "Bearer", Fields: map[string]any{"payload": payload}}, nil
			}
			p, err := op.New(op.Options{Scopes: []string{"reports", "offline_access"}, PairwiseSecret: strings.Repeat("p", 32),
				Extensions: []op.Extension{{Grants: map[string]op.GrantHandler{mintGrant: mint, checkGrant: check}}}})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			const origin = "https://validate.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("v", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: &off})
			must(err)
			tokenURL := origin + "/api/auth/oauth2/token"
			post := func(form url.Values, proof string) (int, map[string]any, http.Header) {
				t.Helper()
				req := httptest.NewRequest("POST", tokenURL, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if proof != "" {
					req.Header.Set("DPoP", proof)
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body, out.Header()
			}
			issue := func(client string, extra url.Values, proof string) map[string]any {
				t.Helper()
				form := url.Values{"grant_type": {mintGrant}, "client_id": {client}, "client_secret": {secret}}
				for k, v := range extra {
					form[k] = v
				}
				status, body, _ := post(form, proof)
				if status != 200 {
					t.Fatal("minting failed", status, body)
				}
				return body
			}
			validate := func(token, caller string) map[string]any {
				t.Helper()
				status, body, _ := post(url.Values{"grant_type": {checkGrant}, "token": {token}, "caller": {caller}}, "")
				if status != 200 {
					t.Fatal("validation failed", status, body)
				}
				return body["payload"].(map[string]any)
			}
			opaque := issue("app", url.Values{"scope": {"reports offline_access"}}, "")
			signed := issue("app", url.Values{"scope": {"reports"}, "resource": {"urn:api"}}, "")
			for _, c := range []struct {
				token, caller string
				active        bool
			}{
				{opaque["access_token"].(string), "", true},
				{opaque["access_token"].(string), "app", true},
				{opaque["access_token"].(string), "stranger", false},
				{signed["access_token"].(string), "", true},
				{signed["access_token"].(string), "linked", true},
				{signed["access_token"].(string), "stranger", false},
				{opaque["refresh_token"].(string), "", false},
				{opaque["refresh_token"].(string), "app", false},
				{"unknown", "", false},
			} {
				payload := validate(c.token, c.caller)
				if payload["active"] != c.active || c.active && (payload["sub"] != "owner" || payload["client_id"] != "app" || payload["sid"] != "sid") {
					t.Fatal("the token validated wrong", c.caller, c.active, payload)
				}
			}
			// The subject is the account ID even for a pairwise client, as
			// another runtime returns it, opaque or signed.
			pairwiseOpaque := issue("pairwise", url.Values{"scope": {"reports"}}, "")["access_token"].(string)
			pairwiseSigned := issue("pairwise", url.Values{"scope": {"reports"}, "resource": {"urn:api"}}, "")["access_token"].(string)
			for _, c := range [][2]string{{pairwiseOpaque, ""}, {pairwiseOpaque, "pairwise"}, {pairwiseSigned, ""}, {pairwiseSigned, "pairwise"}} {
				if payload := validate(c[0], c[1]); payload["active"] != true || payload["sub"] != "owner" {
					t.Fatal("the subject was not the account ID", c[1], payload)
				}
			}
			// A DPoP token's key is returned without a proof.
			key := newDPoPKey(t)
			bound := issue("app", url.Values{"scope": {"reports"}}, key.proof(t, tokenURL))
			if payload := validate(bound["access_token"].(string), "app"); payload["token_type"] != "DPoP" || !reflect.DeepEqual(payload["cnf"], map[string]any{"jkt": key.thumb}) {
				t.Fatal("the DPoP key was not returned", payload)
			}
			// RequireActiveAccessToken refuses inactive tokens with a challenge.
			stored := sha256.Sum256([]byte(opaque["access_token"].(string)))
			write(`UPDATE "oauthAccessToken" SET "expiresAt"=? WHERE "token"=?`, s.date(now.Add(-time.Minute)), base64.RawURLEncoding.EncodeToString(stored[:]))
			for _, token := range []string{opaque["access_token"].(string), "unknown"} {
				status, body, header := post(url.Values{"grant_type": {checkGrant}, "token": {token}, "require": {"yes"}}, "")
				if status != 401 || body["error"] != "invalid_token" || body["error_description"] != "Invalid access token" ||
					header.Get("WWW-Authenticate") != `Bearer error="invalid_token", error_description="Invalid access token"` || header.Get("Access-Control-Expose-Headers") != "WWW-Authenticate" {
					t.Fatal("an inactive token was not refused", status, body, header)
				}
			}
			if status, body, _ := post(url.Values{"grant_type": {checkGrant}, "token": {signed["access_token"].(string)}, "require": {"yes"}}, ""); status != 200 || body["payload"].(map[string]any)["active"] != true {
				t.Fatal("an active token was refused", status, body)
			}
			// An unregistered caller sees tokens inactive.
			for _, token := range []string{signed["access_token"].(string), bound["access_token"].(string)} {
				if payload := validate(token, "missing"); payload["active"] != false {
					t.Fatal("an unregistered caller saw a token active", payload)
				}
			}
		})
	}
}

// With DisableJWTPlugin, a user's ID token from an extension grant is keyed
// with the issued client's own secret: the one the handler authenticated
// it with, or else its stored secret read back, even when the handler
// authenticated another client.
func TestExtensionGrantSecretIDTokens(t *testing.T) {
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
			const grant = "urn:test:secret"
			handler := func(in op.GrantInput) (op.TokenResponse, error) {
				client, err := in.Provider.AuthenticateClient(op.ClientAuthenticationRequest{})
				if err != nil {
					return op.TokenResponse{}, err
				}
				issued := client.ClientID
				if other := in.Form.Get("for"); other != "" {
					issued = other
				}
				return in.Provider.IssueTokens(op.TokenIssueParams{ClientID: issued, UserID: in.Form.Get("user"), Scopes: []string{"openid"}})
			}
			p, err := op.New(op.Options{Scopes: []string{"openid"}, DisableJWTPlugin: true, Registration: op.RegistrationOptions{SecretPrefix: "pre_"},
				Extensions: []op.Extension{{Grants: map[string]op.GrantHandler{grant: handler}}}})
			must(err)
			const origin = "https://secret.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("s", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			session, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@secret.test", Password: "local secret password"})
			must(err)
			first, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{grant}, TokenEndpointAuthMethod: "client_secret_post"})
			must(err)
			second, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{grant}, TokenEndpointAuthMethod: "client_secret_post"})
			must(err)
			mint := func(extra url.Values) map[string]any {
				t.Helper()
				form := url.Values{"grant_type": {grant}, "client_id": {first.ClientID}, "client_secret": {first.ClientSecret}, "user": {session.User.ID}}
				for k, v := range extra {
					form[k] = v
				}
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &body))
				if out.Code != 200 || body["id_token"] == nil {
					t.Fatal("the grant did not issue an ID token", out.Code, body)
				}
				return body
			}
			keyedWith := func(token, secret string) bool {
				signed, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.HS256})
				if err != nil {
					return false
				}
				_, err = signed.Verify([]byte(secret))
				return err == nil
			}
			if token := mint(nil)["id_token"].(string); !keyedWith(token, first.ClientSecret) {
				t.Fatal("the ID token was not keyed with the authenticated client's secret")
			}
			if token := mint(url.Values{"for": {second.ClientID}})["id_token"].(string); !keyedWith(token, second.ClientSecret) || keyedWith(token, first.ClientSecret) {
				t.Fatal("another client's ID token was not keyed with its own secret")
			}
		})
	}
}

// One extension may set every field together: a grant, a client
// authentication method, discovery fields, access token, ID token and
// UserInfo claims, and a client discovery. The provider accepts it, serves
// each part, keeps its own claims and fields, and refuses a second
// extension that repeats a grant, a method, an assertion type or a
// discovery ID; a later extension's discovery field loses to the first.
func TestProviderExtensionSurface(t *testing.T) {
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
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('sid','owner','a',?,?,?)`, s.date(now), s.date(now), s.date(now.Add(time.Hour)))
			const grant, assertionType = "urn:test:surface", "urn:test:attest"
			write(`INSERT INTO "oauthClient" ("id","clientId","tokenEndpointAuthMethod","redirectUris","grantTypes","scopes") VALUES ('app','app','attest','[]',?,?)`, `["`+grant+`"]`, `["openid","email"]`)
			write(`INSERT INTO "oauthResource" ("id","identifier","name") VALUES ('api','urn:api','API')`)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link','urn:api','app')`)
			write(`INSERT INTO "oauthResource" ("id","identifier","name") VALUES ('other','urn:other','Other')`)
			write(`INSERT INTO "oauthResource" ("id","identifier","name","disabled") VALUES ('paused','urn:paused','Paused',?)`, true)
			write(`INSERT INTO "oauthClientResource" ("id","resourceId","clientId") VALUES ('link-paused','urn:paused','app')`)
			strategy := op.ClientAuthenticationStrategy{AssertionTypes: []string{assertionType}, Authenticate: func(_ context.Context, in op.ClientAuthenticationInput) (op.ClientAuthenticationResult, error) {
				if in.ClientID == "" || in.Assertion != "assertion:"+in.ClientID {
					return op.ClientAuthenticationResult{}, &auth.OAuthError{Status: 401, Code: "invalid_client", Description: "bad assertion"}
				}
				// A certificate header stands for a mutual-TLS confirmation.
				result := op.ClientAuthenticationResult{ClientID: in.ClientID}
				if cert := in.Header.Get("X-Cert"); cert != "" {
					result.Confirmation = &op.Confirmation{X5TS256: cert}
				}
				return result, nil
			}}
			// The handler uses the provider object: client lookups, token
			// issuance with the strategy's confirmation, and validation of the
			// issued token or a probe.
			var found, missing *op.ClientDetails
			var validated map[string]any
			handler := func(in op.GrantInput) (op.TokenResponse, error) {
				client, err := in.Provider.AuthenticateClient(op.ClientAuthenticationRequest{AllowPublic: true})
				if err != nil {
					return op.TokenResponse{}, err
				}
				if probe := in.Form.Get("probe"); probe != "" {
					_, err := in.Provider.RequireActiveAccessToken(probe, "")
					return op.TokenResponse{}, err
				}
				if found, err = in.Provider.Client("app"); err != nil {
					return op.TokenResponse{}, err
				}
				if missing, err = in.Provider.Client("missing"); err != nil {
					return op.TokenResponse{}, err
				}
				params := op.TokenIssueParams{ClientID: client.ClientID, UserID: "owner", SessionID: "sid", Scopes: []string{"openid", "email"}, Confirmation: client.Confirmation}
				if client.ClientID == "app" {
					params.Resources = []string{"urn:api"}
					if target := in.Form.Get("target"); target != "" {
						params.Resources = []string{target}
					}
				}
				issued, err := in.Provider.IssueTokens(params)
				if err != nil {
					return issued, err
				}
				validated, err = in.Provider.ValidateAccessToken(issued.AccessToken, "")
				return issued, err
			}
			ext := op.Extension{
				Grants:               map[string]op.GrantHandler{grant: handler},
				ClientAuthentication: map[string]op.ClientAuthenticationStrategy{"attest": strategy},
				Metadata: func(op.MetadataInput) map[string]any {
					return map[string]any{"credential_issuer": "https://vc.example.test", "issuer": "forged"}
				},
				AccessTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
					return map[string]any{"ext_access": "yes", "client_id": "forged", "cnf": "forged"}, nil
				},
				IDTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
					return map[string]any{"ext_id": "yes", "sub": "forged"}, nil
				},
				UserInfoClaims: func(context.Context, op.UserInfoInput) (map[string]any, error) {
					return map[string]any{"ext_userinfo": "yes", "sub": "forged"}, nil
				},
				ClientDiscoveries: []op.ClientDiscovery{{ID: "surface", Matches: func(id string) bool { return strings.HasPrefix(id, "https://discovered.example.test/") },
					Resolve: func(ctx context.Context, req op.DiscoveryRequest) (*op.DiscoveredClient, error) {
						doc, err := op.ParseClientMetadataDocument([]byte(`{"client_id":"` + req.ClientID + `","grant_types":["` + grant + `"],"token_endpoint_auth_method":"none"}`))
						if err != nil {
							return nil, err
						}
						result, err := req.Register(ctx, doc)
						if err != nil {
							return nil, err
						}
						return &result.Client, nil
					},
					Metadata: map[string]any{"client_id_metadata_document_supported": true, "issuer": "forged"}}},
			}
			const origin = "https://surface.example.test"
			var logs bytes.Buffer
			host := func(extensions ...op.Extension) (*auth.Auth, error) {
				p, err := op.New(op.Options{Scopes: []string{"openid", "email"}, Extensions: extensions, UserInfo: op.UserInfoOptions{SupportedClaims: []string{"sub", "email", "ext_id"}}})
				if err != nil {
					return nil, err
				}
				signing, err := auth.NewJWT(auth.JWTOptions{})
				must(err)
				off := false
				return auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("e", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: &off, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			}
			h, err := host(ext)
			must(err)
			document := func(h *auth.Auth) map[string]any {
				t.Helper()
				raw, ok := h.WellKnownJSON("/.well-known/oauth-authorization-server/api/auth")
				var doc map[string]any
				if !ok || json.Unmarshal(raw, &doc) != nil {
					t.Fatal("no discovery document", string(raw))
				}
				return doc
			}
			doc := document(h)
			grants, _ := doc["grant_types_supported"].([]any)
			if doc["issuer"] != origin+"/api/auth" || doc["credential_issuer"] != "https://vc.example.test" || doc["client_id_metadata_document_supported"] != true || !slices.Contains(grants, any(grant)) {
				t.Fatal("the discovery document lacks the extension's fields or lost its own", doc)
			}
			for _, field := range []string{"token_endpoint_auth_methods_supported", "introspection_endpoint_auth_methods_supported", "revocation_endpoint_auth_methods_supported"} {
				if methods, _ := doc[field].([]any); !slices.Contains(methods, any("attest")) {
					t.Fatal("discovery did not list the extension method", field, doc[field])
				}
			}
			// The advertised claims include the extension's ID token claim.
			if config, err := op.GetOpenIDConfig(h); err != nil || !slices.Contains(config.ClaimsSupported, "ext_id") {
				t.Fatal("the extension's claim was not advertised", config.ClaimsSupported, err)
			}
			mintWith := func(assertion string, extra url.Values) (int, map[string]any, http.Header) {
				t.Helper()
				form := url.Values{"grant_type": {grant}, "client_id": {"app"}, "client_assertion_type": {assertionType}, "client_assertion": {assertion}}
				for k, v := range extra {
					form[k] = v
				}
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body, out.Header()
			}
			mint := func(assertion string) (int, map[string]any) {
				t.Helper()
				form := url.Values{"grant_type": {grant}, "client_id": {"app"}, "client_assertion_type": {assertionType}, "client_assertion": {assertion}}
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("X-Cert", "cert")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body
			}
			if status, body := mint("forged"); status != 401 || body["error"] != "invalid_client" {
				t.Fatal("a refused assertion reached the grant", status, body)
			}
			status, body := mint("assertion:app")
			if status != 200 {
				t.Fatal("the extension grant failed", status, body)
			}
			access, err := h.VerifyJWT(ctx, body["access_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:api", Subject: "owner"})
			must(err)
			if access["ext_access"] != "yes" || access["client_id"] != "app" {
				t.Fatal("the access token lacks the extension's claim or lost the issuer's", access)
			}
			// The strategy's confirmation is the token's cnf; a contributor's
			// cnf is dropped.
			if cnf, _ := access["cnf"].(map[string]any); len(cnf) != 1 || cnf["x5t#S256"] != "cert" {
				t.Fatal("the confirmation did not reach cnf", access["cnf"])
			}
			if found == nil || found.ClientID != "app" || missing != nil || validated["active"] != true || validated["sub"] != "owner" {
				t.Fatal("the provider object's lookups or validation were wrong", found, missing, validated)
			}
			if status, body, header := mintWith("assertion:app", url.Values{"probe": {"bogus"}}); status != 401 || body["error"] != "invalid_token" || !strings.HasPrefix(header.Get("WWW-Authenticate"), "Bearer") {
				t.Fatal("an inactive token was not refused with a Bearer challenge", status, body, header)
			}
			// Without a confirmation the token has no cnf at all.
			if status, body, _ := mintWith("assertion:app", nil); status != 200 {
				t.Fatal("an unconfirmed grant failed", status, body)
			} else if plain, err := h.VerifyJWT(ctx, body["access_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:api"}); err != nil || plain["cnf"] != nil {
				t.Fatal("a contributor's cnf reached an unconfirmed token", plain, err)
			}
			// Issuance applies the resource policy: an unlinked, unknown or
			// disabled resource is refused.
			for _, target := range []string{"urn:other", "urn:missing", "urn:paused"} {
				if status, body, _ := mintWith("assertion:app", url.Values{"target": {target}}); status != 400 || body["error"] != "invalid_target" {
					t.Fatal("a resource outside the policy was issued", target, status, body)
				}
			}
			id, err := h.VerifyJWT(ctx, body["id_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "app"})
			must(err)
			if id["ext_id"] != "yes" || id["sub"] != "owner" {
				t.Fatal("the ID token lacks the extension's claim or lost the issuer's", id)
			}
			req := httptest.NewRequest("GET", origin+"/api/auth/oauth2/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+body["access_token"].(string))
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			var info map[string]any
			if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &info) != nil || info["ext_userinfo"] != "yes" || info["sub"] != "owner" {
				t.Fatal("UserInfo lacks the extension's claim or lost the issuer's", out.Code, out.Body.String())
			}
			// The discovery resolves an unregistered public client, which then
			// uses the extension's grant.
			const discovered = "https://discovered.example.test/client.json"
			form := url.Values{"grant_type": {grant}, "client_id": {discovered}}
			req = httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out = httptest.NewRecorder()
			h.ServeHTTP(out, req)
			var issued map[string]any
			_ = json.Unmarshal(out.Body.Bytes(), &issued)
			if out.Code != 200 || issued["access_token"] == nil {
				t.Fatal("a discovered client could not use the extension's grant", out.Code, issued)
			}
			var source string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientDiscoveryId" FROM "oauthClient" WHERE "clientId"=?`), discovered).Scan(&source))
			if source != "surface" {
				t.Fatal("the discovered client was not stored for its discovery", source)
			}
			// Without its discovery, the stored client fails closed.
			bare := ext
			bare.ClientDiscoveries = nil
			without, err := host(bare)
			must(err)
			req = httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out = httptest.NewRecorder()
			without.ServeHTTP(out, req)
			if out.Code < 400 || !strings.Contains(out.Body.String(), "invalid_client") {
				t.Fatal("a discovered client was served without its discovery", out.Code, out.Body.String())
			}
			// A second extension may not repeat a dispatched kind.
			for refusal, other := range map[string]op.Extension{
				"extension grant type is defined twice":                     {Grants: map[string]op.GrantHandler{grant: handler}},
				`extension authentication method "attest" is defined twice`: {ClientAuthentication: map[string]op.ClientAuthenticationStrategy{"attest": strategy}},
				`client assertion type "urn:test:attest" is defined twice`:  {ClientAuthentication: map[string]op.ClientAuthenticationStrategy{"other": strategy}},
				`client discovery "surface" is registered more than once`:   {ClientDiscoveries: []op.ClientDiscovery{{ID: "surface", Matches: func(string) bool { return false }, Resolve: ext.ClientDiscoveries[0].Resolve}}},
			} {
				if _, err := host(ext, other); err == nil || !strings.Contains(err.Error(), refusal) {
					t.Fatal("a second extension's repetition was not refused", refusal, err)
				}
			}
			logs.Reset()
			second, err := host(ext, op.Extension{Metadata: func(op.MetadataInput) map[string]any { return map[string]any{"credential_issuer": "second"} },
				AccessTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
					return map[string]any{"ext_access": "second"}, nil
				},
				IDTokenClaims: func(context.Context, op.TokenClaimsInput) (map[string]any, error) {
					return map[string]any{"ext_id": "second"}, nil
				},
				UserInfoClaims: func(context.Context, op.UserInfoInput) (map[string]any, error) {
					return map[string]any{"ext_userinfo": "second"}, nil
				}})
			must(err)
			if doc := document(second); doc["credential_issuer"] != "https://vc.example.test" {
				t.Fatal("a later extension replaced an earlier one's discovery field", doc["credential_issuer"])
			}
			if !strings.Contains(logs.String(), "credential_issuer") {
				t.Fatal("the shared discovery field was not logged", logs.String())
			}
			// The first extension also wins each shared claim, with a warning.
			h = second
			status, body = mint("assertion:app")
			if status != 200 {
				t.Fatal("the grant failed with two extensions", status, body)
			}
			shared, err := h.VerifyJWT(ctx, body["access_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "urn:api"})
			must(err)
			sharedID, err := h.VerifyJWT(ctx, body["id_token"].(string), auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "app"})
			must(err)
			req = httptest.NewRequest("GET", origin+"/api/auth/oauth2/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+body["access_token"].(string))
			out = httptest.NewRecorder()
			h.ServeHTTP(out, req)
			var sharedInfo map[string]any
			must(json.Unmarshal(out.Body.Bytes(), &sharedInfo))
			if shared["ext_access"] != "yes" || sharedID["ext_id"] != "yes" || sharedInfo["ext_userinfo"] != "yes" {
				t.Fatal("a later extension replaced an earlier one's claim", shared["ext_access"], sharedID["ext_id"], sharedInfo["ext_userinfo"])
			}
			for _, warning := range []string{"same access token claim", "same ID token claim", "UserInfo extensions supplied the same claim"} {
				if !strings.Contains(logs.String(), warning) {
					t.Fatal("a shared claim was not logged", warning, logs.String())
				}
			}
		})
	}
}
