package sqlstore

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	"github.com/Plain-Org/plain-auth/plugins/cimd"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
	jose "github.com/go-jose/go-jose/v4"
)

// A client cannot use the client_credentials grant until server code
// allows it scopes, at creation or by an update, under the
// configure-client-credentials-scopes privilege. The client must be
// confidential with the grant, and each scope must be configured and not
// openid, profile, email or offline_access. A token request may ask for any
// allowed scope and gets all of them without one. Dynamic registration,
// create-client, the owner's update-client and a client metadata document
// declare the grant but never set the list.
func TestClientCredentialsScopeRules(t *testing.T) {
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
			docs := &documents{bodies: map[string]string{}, fetched: map[string]int{}}
			discovery, err := cimd.NewClientDiscovery(cimd.Options{Transport: docs})
			must(err)
			deny := false
			opts := op.Options{Scopes: []string{"openid", "profile", "email", "offline_access", "reports", "extra"}, Registration: op.RegistrationOptions{Enabled: true},
				Extensions: []op.Extension{{ClientDiscoveries: []op.ClientDiscovery{discovery}}},
				ClientPrivileges: func(_ context.Context, a op.ClientAccess) (bool, error) {
					return a.Action != "configure-client-credentials-scopes" || !deny, nil
				}}
			p, err := op.New(opts)
			must(err)
			const origin = "https://machine-rules.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("m", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			signed, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@machine-rules.test", Password: "local machine rules password"})
			must(err)
			cookie := h.SessionCookie(*signed.Token, true).String()
			headers := http.Header{"Cookie": {cookie}}
			manager, err := op.NewClientManager(h, s, opts)
			must(err)
			stored := func(id string) string {
				t.Helper()
				var v sql.NullString
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientCredentialsScopes" FROM "oauthClient" WHERE "clientId"=?`), id).Scan(&v))
				return v.String
			}
			token := func(form url.Values) (int, map[string]any) {
				t.Helper()
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body
			}
			post := func(path string, body map[string]any) (int, map[string]any) {
				t.Helper()
				raw, _ := json.Marshal(body)
				req := httptest.NewRequest("POST", origin+"/api/auth"+path, strings.NewReader(string(raw)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", origin)
				req.Header.Set("Cookie", cookie)
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var reply map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &reply)
				return out.Code, reply
			}
			// Dynamic registration and create-client declare the grant but
			// ignore a requested list, so the client cannot use it yet.
			for _, path := range []string{"/oauth2/register", "/oauth2/create-client"} {
				status, app := post(path, map[string]any{"grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": "client_secret_post", "client_credentials_scopes": []string{"reports"}})
				id, _ := app["client_id"].(string)
				if status != 201 || id == "" || (stored(id) != "" && !sameJSON(stored(id), `[]`)) {
					t.Fatal("a registration set machine scopes", path, status, app, stored(id))
				}
				if status, body := token(url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {app["client_secret"].(string)}}); status != 400 || body["error"] != "unauthorized_client" {
					t.Fatal("a client without machine scopes got a token", path, status, body)
				}
			}
			// A client metadata document cannot set the list either.
			_, key, err := ed25519.GenerateKey(nil)
			must(err)
			set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), Algorithm: "EdDSA", Use: "sig", KeyID: "k"}}})
			const document = "https://machine.example.test/client.json"
			docs.set(document, `{"client_id":"`+document+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks":`+string(set)+`,"client_credentials_scopes":["reports"]}`)
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
			must(err)
			claims, _ := json.Marshal(map[string]any{"iss": document, "sub": document, "aud": origin + "/api/auth/oauth2/token", "exp": time.Now().Unix() + 60, "jti": "machine-doc"})
			jws, err := signer.Sign(claims)
			must(err)
			assertion, _ := jws.CompactSerialize()
			if status, body := token(url.Values{"grant_type": {"client_credentials"}, "client_id": {document}, "client_assertion_type": {op.ClientAssertionType}, "client_assertion": {assertion}}); status != 400 || body["error"] != "unauthorized_client" ||
				!sameJSON(stored(document), `[]`) {
				t.Fatal("a metadata document set machine scopes", status, body, stored(document))
			}
			// Server code allows scopes, under its own privilege, only for a
			// confidential client with the grant and only configured scopes
			// other than openid, profile, email and offline_access.
			machine, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_post"}})
			must(err)
			deny = true
			if _, err := manager.SetClientCredentialsScopes(ctx, headers, machine.ClientID, []string{"reports"}); err == nil {
				t.Fatal("machine scopes were set without the privilege")
			}
			deny = false
			refusal := func(in op.ClientCreation, want string) {
				t.Helper()
				var oauth *auth.OAuthError
				var api *auth.APIError
				_, err := manager.CreateClient(ctx, headers, in)
				if !(errors.As(err, &oauth) && strings.Contains(oauth.Description, want) || errors.As(err, &api) && strings.Contains(api.Message, want)) {
					t.Fatal("machine scopes were accepted", want, err)
				}
			}
			grant := op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_post"}
			public := grant
			public.TokenEndpointAuthMethod = "none"
			refusal(op.ClientCreation{RegistrationMetadata: public, ClientCredentialsScopes: []string{"reports"}}, "public clients cannot be assigned client_credentials scopes")
			refusal(op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}}, ClientCredentialsScopes: []string{"reports"}}, "client_credentials_scopes requires the client_credentials grant")
			for _, reserved := range []string{"openid", "profile", "email", "offline_access"} {
				refusal(op.ClientCreation{RegistrationMetadata: grant, ClientCredentialsScopes: []string{reserved}}, reserved)
			}
			refusal(op.ClientCreation{RegistrationMetadata: grant, ClientCredentialsScopes: []string{"unknown"}}, "unknown")
			created, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: grant, ClientCredentialsScopes: []string{"reports"}})
			must(err)
			if status, body := token(url.Values{"grant_type": {"client_credentials"}, "client_id": {created.ClientID}, "client_secret": {created.ClientSecret}}); status != 200 || body["scope"] != "reports" {
				t.Fatal("a client created with machine scopes did not get them", status, body)
			}
			if allowed, err := manager.SetClientCredentialsScopes(ctx, headers, machine.ClientID, []string{"reports"}); err != nil || len(allowed) != 1 {
				t.Fatal("allowed machine scopes were not set", allowed, err)
			}
			// An administrator's update sets the list under the same privilege.
			deny = true
			if _, err := manager.UpdateClient(ctx, headers, machine.ClientID, op.ClientAdminUpdate{ClientCredentialsScopes: []string{"reports", "extra"}}); err == nil || !sameJSON(stored(machine.ClientID), `["reports"]`) {
				t.Fatal("an update set machine scopes without the privilege", err, stored(machine.ClientID))
			}
			deny = false
			if _, err := manager.UpdateClient(ctx, headers, machine.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"client_name": "Machine"}, ClientCredentialsScopes: []string{"extra"}}); err != nil || !sameJSON(stored(machine.ClientID), `["extra"]`) {
				t.Fatal("an administrator's update with fields did not set machine scopes", err, stored(machine.ClientID))
			}
			if _, err := manager.UpdateClient(ctx, headers, machine.ClientID, op.ClientAdminUpdate{ClientCredentialsScopes: []string{"reports", "extra"}}); err != nil || !sameJSON(stored(machine.ClientID), `["reports","extra"]`) {
				t.Fatal("an administrator's update did not set machine scopes", err, stored(machine.ClientID))
			}
			// The owner's update ignores a requested list.
			if status, reply := post("/oauth2/update-client", map[string]any{"client_id": machine.ClientID, "update": map[string]any{"client_credentials_scopes": []string{"extra"}}}); status != 200 ||
				!sameJSON(stored(machine.ClientID), `["reports","extra"]`) {
				t.Fatal("the owner's update changed machine scopes", status, reply, stored(machine.ClientID))
			}
			// A request may ask for any allowed scope and gets all without one.
			form := func(scope string) url.Values {
				v := url.Values{"grant_type": {"client_credentials"}, "client_id": {machine.ClientID}, "client_secret": {machine.ClientSecret}}
				if scope != "" {
					v.Set("scope", scope)
				}
				return v
			}
			if status, body := token(form("")); status != 200 || body["scope"] != "reports extra" {
				t.Fatal("a request without a scope did not get every machine scope", status, body)
			}
			if status, body := token(form("extra")); status != 200 || body["scope"] != "extra" {
				t.Fatal("a request for one machine scope was not narrowed", status, body)
			}
			if status, body := token(form("openid")); status != 400 || body["error"] != "invalid_scope" {
				t.Fatal("a request for a user scope was granted", status, body)
			}
		})
	}
}
