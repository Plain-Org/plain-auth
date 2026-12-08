package sqlstore

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
	jose "github.com/go-jose/go-jose/v4"
)

// An extension authentication method: a client registered for it gets no
// secret, and authenticates at the token, introspection and revocation
// endpoints with a client assertion its strategy proves, before any store
// call and with each endpoint's URL as the audience. A refused assertion,
// a mismatched client_id and a mismatched registered method are refused, the
// last two with 400 invalid_client as for private_key_jwt,
// and discovery lists the method on all three endpoints.
func TestExtensionClientAuthentication(t *testing.T) {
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
			const assertionType = "urn:test:assertion"
			var mu sync.Mutex
			var audiences, ids, types, requestIDs []string
			strategy := op.ClientAuthenticationStrategy{AssertionTypes: []string{assertionType}, Authenticate: func(ctx context.Context, in op.ClientAuthenticationInput) (op.ClientAuthenticationResult, error) {
				mu.Lock()
				audiences = append(audiences, in.ExpectedAudience)
				ids, types, requestIDs = append(ids, in.ClientID), append(types, in.AssertionType), append(requestIDs, in.Header.Get("X-Request-ID"))
				mu.Unlock()
				id, ok := strings.CutPrefix(in.Assertion, "assertion:")
				if !ok {
					return op.ClientAuthenticationResult{}, &auth.OAuthError{Status: 401, Code: "invalid_client", Description: "bad assertion"}
				}
				// The strategy may read the same store: it runs outside any transaction.
				if _, err := s.LookupOAuthClient(ctx, id); err != nil && err != op.ErrClientNotFound {
					return op.ClientAuthenticationResult{}, err
				}
				return op.ClientAuthenticationResult{ClientID: id}, nil
			}}
			opts := op.Options{Scopes: []string{"reports"}, Extensions: []op.Extension{{ClientAuthentication: map[string]op.ClientAuthenticationStrategy{"assertion": strategy}}},
				ClientPrivileges: func(context.Context, op.ClientAccess) (bool, error) { return true, nil }}
			p, err := op.New(opts)
			must(err)
			const origin = "https://assert.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("x", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			_, err = owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@assert.test", Password: "local assertion password"})
			must(err)
			// A client registered for the method gets no secret.
			registered, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "assertion"})
			must(err)
			if registered.ClientSecret != "" || registered.TokenEndpointAuthMethod != "assertion" {
				t.Fatal("a client registered for the extension method got a secret", registered)
			}
			id := registered.ClientID
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "clientCredentialsScopes"=? WHERE "clientId"=?`), `["reports"]`, id)
			must(err)
			post := func(path string, form url.Values, header http.Header) (int, map[string]any, http.Header) {
				t.Helper()
				req := httptest.NewRequest("POST", origin+"/api/auth"+path, strings.NewReader(form.Encode()))
				req.Header = header.Clone()
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body, out.Header()
			}
			assertion := func(form url.Values, value string) url.Values {
				form.Set("client_assertion_type", assertionType)
				form.Set("client_assertion", value)
				return form
			}
			status, body, _ := post("/oauth2/token", assertion(url.Values{"grant_type": {"client_credentials"}}, "assertion:"+id), http.Header{"X-Request-Id": {"req-1"}})
			if status != 200 || body["scope"] != "reports" {
				t.Fatal("the extension assertion did not authenticate the client", status, body)
			}
			token := body["access_token"].(string)
			if status, body, _ := post("/oauth2/introspect", assertion(url.Values{"token": {token}}, "assertion:"+id), http.Header{}); status != 200 || body["active"] != true {
				t.Fatal("introspection refused the extension assertion", status, body)
			}
			if status, body, _ := post("/oauth2/revoke", assertion(url.Values{"token": {token}}, "assertion:"+id), http.Header{}); status != 200 {
				t.Fatal("revocation refused the extension assertion", status, body)
			}
			mu.Lock()
			seen := slices.Clone(audiences)
			mu.Unlock()
			if !slices.Equal(seen, []string{origin + "/api/auth/oauth2/token", origin + "/api/auth/oauth2/introspect", origin + "/api/auth/oauth2/revoke"}) {
				t.Fatal("the strategy did not see each endpoint as the audience", seen)
			}
			// Refusals.
			if status, body, header := post("/oauth2/token", assertion(url.Values{"grant_type": {"client_credentials"}}, "forged"), http.Header{}); status != 401 || body["error"] != "invalid_client" || header.Get("WWW-Authenticate") == "" {
				t.Fatal("a refused assertion was not 401 invalid_client", status, body)
			}
			if status, body, _ := post("/oauth2/token", assertion(url.Values{"grant_type": {"client_credentials"}, "client_id": {"other"}}, "assertion:"+id), http.Header{}); status != 400 || body["error"] != "invalid_client" {
				t.Fatal("a mismatched client_id was accepted", status, body)
			}
			if status, body, _ := post("/oauth2/token", assertion(url.Values{"grant_type": {"client_credentials"}, "client_id": {id}}, "assertion:"+id), http.Header{}); status != 200 {
				t.Fatal("a matching client_id was refused", status, body)
			}
			// The strategy sees the form's client_id, empty when absent, the
			// assertion type sent and a copy of the request headers.
			mu.Lock()
			if !slices.Equal(ids, []string{"", "", "", "", "other", id}) || slices.ContainsFunc(types, func(v string) bool { return v != assertionType }) ||
				!slices.Equal(requestIDs, []string{"req-1", "", "", "", "", ""}) {
				t.Fatal("the strategy did not receive the request's client_id, assertion type and headers", ids, types, requestIDs)
			}
			mu.Unlock()
			// The pairing, repetition and one-method rules apply before the strategy runs.
			mu.Lock()
			calls := len(audiences)
			mu.Unlock()
			for description, form := range map[string]url.Values{
				"client_assertion and client_assertion_type must both be provided": {"grant_type": {"client_credentials"}, "client_assertion_type": {assertionType}},
				"client_assertion must not be repeated":                            {"grant_type": {"client_credentials"}, "client_assertion_type": {assertionType}, "client_assertion": {"assertion:" + id, "assertion:" + id}},
				"A request must use only one client authentication method":         assertion(url.Values{"grant_type": {"client_credentials"}, "client_secret": {"secret"}}, "assertion:"+id),
			} {
				if status, body, _ := post("/oauth2/token", form, http.Header{}); status == 200 || body["error_description"] != description {
					t.Fatal("a malformed extension assertion was not refused", description, status, body)
				}
			}
			if status, body, _ := post("/oauth2/token", assertion(url.Values{"grant_type": {"client_credentials"}}, "assertion:"+id), http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(id+":secret"))}}); status != 400 || body["error_description"] != "A request must use only one client authentication method" {
				t.Fatal("an extension assertion with Basic was accepted", status, body)
			}
			mu.Lock()
			strategyCalls := len(audiences)
			mu.Unlock()
			if strategyCalls != calls {
				t.Fatal("the strategy ran for a malformed request", strategyCalls, calls)
			}
			if status, body, _ := post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(id+":secret"))}}); status != 401 || !strings.Contains(body["error_description"].(string), "cannot use client_secret_basic") {
				t.Fatal("Basic was accepted for an extension client", status, body)
			}
			secretClient, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}})
			must(err)
			if status, body, _ := post("/oauth2/token", assertion(url.Values{"grant_type": {"client_credentials"}}, "assertion:"+secretClient.ClientID), http.Header{}); status != 400 || !strings.Contains(body["error_description"].(string), "cannot use assertion") {
				t.Fatal("the extension assertion was accepted for a secret client", status, body)
			}
			// Client secrets are read from the Basic scheme in any case, with
			// spaces after it, or from the form, where empty values are
			// ignored. A repeated value, a malformed Basic value, another
			// scheme or a malformed header is refused, and no strategy runs.
			postClient, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_post"})
			must(err)
			for _, machine := range []string{secretClient.ClientID, postClient.ClientID} {
				_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "clientCredentialsScopes"=? WHERE "clientId"=?`), `["reports"]`, machine)
				must(err)
			}
			mu.Lock()
			calls = len(audiences)
			mu.Unlock()
			basic := base64.StdEncoding.EncodeToString([]byte(secretClient.ClientID + ":" + secretClient.ClientSecret))
			if status, body, _ := post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, http.Header{"Authorization": {"bAsIc   " + basic}}); status != 200 || body["scope"] != "reports" {
				t.Fatal("the Basic scheme was not read in any case with spaces", status, body)
			}
			if status, body, _ := post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {postClient.ClientID, ""}, "client_secret": {"", postClient.ClientSecret}}, http.Header{}); status != 200 || body["scope"] != "reports" {
				t.Fatal("form credentials with empty repeats were refused", status, body)
			}
			for field, form := range map[string]url.Values{
				"client_id":     {"grant_type": {"client_credentials"}, "client_id": {postClient.ClientID, postClient.ClientID}, "client_secret": {postClient.ClientSecret}},
				"client_secret": {"grant_type": {"client_credentials"}, "client_id": {postClient.ClientID}, "client_secret": {postClient.ClientSecret, postClient.ClientSecret}},
			} {
				if status, body, _ := post("/oauth2/token", form, http.Header{}); status != 400 || body["error"] != "invalid_request" || body["error_description"] != field+" must not be repeated" {
					t.Fatal("a repeated credential was not refused", field, status, body)
				}
			}
			for value, scheme := range map[string]string{"Basic !!!": "Basic", "Bearer x": "Bearer"} {
				if status, body, header := post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, http.Header{"Authorization": {value}}); status != 401 || body["error"] != "invalid_client" || !strings.HasPrefix(header.Get("WWW-Authenticate"), scheme) {
					t.Fatal("an unusable authorization header was not challenged", value, status, body, header)
				}
			}
			if status, body, _ := post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, http.Header{"Authorization": {"@bad value"}}); status != 400 || body["error"] != "invalid_request" || body["error_description"] != "Invalid authorization header format" {
				t.Fatal("a malformed authorization header was not refused", status, body)
			}
			// A private_key_jwt client signs a jwt-bearer assertion with its
			// registered key, and a public client names itself at revocation.
			public, private, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			set, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, Algorithm: "EdDSA", Use: "sig", KeyID: "signer"}}})
			must(err)
			signerClient, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "private_key_jwt", JWKS: set})
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "clientCredentialsScopes"=? WHERE "clientId"=?`), `["reports"]`, signerClient.ClientID)
			must(err)
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", "signer"))
			must(err)
			claims, err := json.Marshal(map[string]any{"iss": signerClient.ClientID, "sub": signerClient.ClientID, "aud": origin + "/api/auth/oauth2/token", "exp": time.Now().Unix() + 60, "jti": rand.Text()})
			must(err)
			signed, err := signer.Sign(claims)
			must(err)
			jwt, err := signed.CompactSerialize()
			must(err)
			if status, body, _ := post("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "client_assertion_type": {op.ClientAssertionType}, "client_assertion": {jwt}}, http.Header{}); status != 200 || body["scope"] != "reports" {
				t.Fatal("a private_key_jwt client was not authenticated", status, body)
			}
			publicClient, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, TokenEndpointAuthMethod: "none"})
			must(err)
			if status, body, _ := post("/oauth2/revoke", url.Values{"client_id": {publicClient.ClientID}, "token": {"unknown-token"}}, http.Header{}); status != 200 {
				t.Fatal("a public client naming itself was refused at revocation", status, body)
			}
			mu.Lock()
			strategyCalls = len(audiences)
			mu.Unlock()
			if strategyCalls != calls {
				t.Fatal("the strategy ran for a built-in method", strategyCalls, calls)
			}
			// Discovery lists the method on every endpoint.
			doc, err := op.GetAuthorizationServerConfig(h)
			must(err)
			for name, list := range map[string][]string{"token": doc.TokenEndpointAuthMethods, "introspection": doc.IntrospectionEndpointAuthMethods, "revocation": doc.RevocationEndpointAuthMethods} {
				if !slices.Contains(list, "assertion") {
					t.Fatal("discovery did not list the extension method", name, list)
				}
			}
		})
	}
}

// A strategy that calls ConsumeClientAssertion binds the audience and
// bounds the lifetime before it spends each jti once: a second token
// request with it is refused with 400 invalid_client, another pool on the
// same database sees the spend, and the same jti for another client is
// accepted. The provider still refuses an unregistered client.
func TestExtensionAssertionReplay(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dsn := organizationTestDSN(t, dialect)
			s, err := OpenWithOptions(ctx, dialect, dsn, []string{"oauth-provider"}, schema.Options{})
			must(err)
			t.Cleanup(func() { s.Close() })
			other, err := OpenWithOptions(ctx, dialect, dsn, []string{"oauth-provider"}, schema.Options{})
			must(err)
			t.Cleanup(func() { other.Close() })
			const assertionType = "urn:test:assertion"
			// The strategy trusts the payload as if its signature were verified.
			strategy := op.ClientAuthenticationStrategy{AssertionTypes: []string{assertionType}, Authenticate: func(ctx context.Context, in op.ClientAuthenticationInput) (op.ClientAuthenticationResult, error) {
				var claims struct {
					Sub string `json:"sub"`
				}
				payload := []byte(in.Assertion)
				if err := json.Unmarshal(payload, &claims); err != nil {
					return op.ClientAuthenticationResult{}, &auth.OAuthError{Status: 401, Code: "invalid_client", Description: "bad assertion"}
				}
				if err := in.ConsumeClientAssertion(ctx, "urn:test:"+claims.Sub, payload); err != nil {
					return op.ClientAuthenticationResult{}, err
				}
				return op.ClientAuthenticationResult{ClientID: claims.Sub}, nil
			}}
			p, err := op.New(op.Options{Scopes: []string{"reports"}, Extensions: []op.Extension{{ClientAuthentication: map[string]op.ClientAuthenticationStrategy{"assertion": strategy}}}})
			must(err)
			const origin = "https://replay.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("y", 40), Store: s, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			for _, id := range []string{"one", "two"} {
				_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "oauthClient" ("id","clientId","tokenEndpointAuthMethod","redirectUris","grantTypes","clientCredentialsScopes") VALUES (?,?,'assertion','[]',?,?)`),
					id, id, `["client_credentials"]`, `["reports"]`)
				must(err)
			}
			tokenURL := origin + "/api/auth/oauth2/token"
			exchangeWith := func(client, jti string, overrides map[string]any) (int, map[string]any) {
				t.Helper()
				payload := map[string]any{"sub": client, "aud": tokenURL, "exp": time.Now().Unix() + 60, "jti": jti}
				for k, v := range overrides {
					payload[k] = v
				}
				claims, _ := json.Marshal(payload)
				form := url.Values{"grant_type": {"client_credentials"}, "client_assertion_type": {assertionType}, "client_assertion": {string(claims)}}
				req := httptest.NewRequest("POST", tokenURL, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body
			}
			exchange := func(client, jti string) (int, map[string]any) {
				t.Helper()
				return exchangeWith(client, jti, nil)
			}
			// The audience and lifetime are checked before the jti is spent.
			now := time.Now().Unix()
			for description, overrides := range map[string]map[string]any{
				"client assertion aud does not match the endpoint":         {"aud": origin + "/api/auth/oauth2/introspect"},
				"client assertion has expired":                             {"exp": now - 61},
				"client assertion exp is too far in the future (max 300s)": {"exp": now + 400},
				"client assertion iat is too far in the past (max 300s)":   {"iat": now - 400},
			} {
				if status, body := exchangeWith("one", "first", overrides); status != 400 || body["error"] != "invalid_client" || body["error_description"] != description {
					t.Fatal("a bad assertion was not refused", description, status, body)
				}
			}
			// The provider still refuses a client it will not authorize.
			if status, body := exchange("three", "unregistered"); status != 400 || body["error"] != "invalid_client" || body["error_description"] != "client not found" {
				t.Fatal("an unregistered client was authenticated", status, body)
			}
			if status, body := exchange("one", "first"); status != 200 {
				t.Fatal("the first assertion was refused", status, body)
			}
			if status, body := exchange("one", "first"); status != 400 || body["error"] != "invalid_client" || body["error_description"] != "client assertion jti has already been used" {
				t.Fatal("a replayed assertion was accepted", status, body)
			}
			if status, body := exchange("two", "first"); status != 200 {
				t.Fatal("the same jti for another client was refused", status, body)
			}
			// Another pool sees the spend, and its own spend is seen here.
			digest := func(namespace, jti string) string {
				sum := sha256.Sum256([]byte(namespace + ":" + jti))
				return base64.RawURLEncoding.EncodeToString(sum[:24])
			}
			expires := time.Now().Add(time.Minute)
			if err := other.ReserveOAuthClientAssertion(ctx, digest("urn:test:one", "first"), expires); err != op.ErrAssertionReplay {
				t.Fatal("another pool did not see the spend", err)
			}
			must(other.ReserveOAuthClientAssertion(ctx, digest("urn:test:one", "second"), expires))
			if status, body := exchange("one", "second"); status != 400 || body["error_description"] != "client assertion jti has already been used" {
				t.Fatal("a spend from another pool was not seen", status, body)
			}
		})
	}
}
