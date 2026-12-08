package sqlstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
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

// Server code creates clients with administrator settings: consent
// skipping, end session, PKCE, machine scopes and metadata are stored,
// assigning machine scopes and linking requested resources each need their
// own approval, and the response always names the machine scopes.
func TestAdminClientCreation(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			s, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"oauth-provider", "admin"}, schema.Options{})
			must(err)
			t.Cleanup(func() { s.Close() })
			var denyScopes, denyCreate, denyUpdate bool
			opts := op.Options{Scopes: []string{"openid", "reports"}, Registration: op.RegistrationOptions{DefaultResources: []string{"urn:reports"}},
				ImmutableClientIDs: []string{"operator-managed"}, PairwiseSecret: strings.Repeat("p", 32),
				Resources: []op.ResourceDefinition{{Identifier: "urn:reports"}, {Identifier: "urn:billing"}, {Identifier: "urn:extra"}},
				ClientPrivileges: func(_ context.Context, a op.ClientAccess) (bool, error) {
					return !(a.Action == "configure-client-credentials-scopes" && denyScopes) && !(a.Action == "create" && denyCreate) && !(a.Action == "update" && denyUpdate), nil
				}}
			p, err := op.New(opts)
			must(err)
			const origin = "https://admin.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("d", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			signed, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Admin", Email: "admin@admin.test", Password: "local admin test password"})
			must(err)
			headers := http.Header{"Cookie": {h.SessionCookie(*signed.Token, true).String()}}
			manager, err := op.NewClientManager(h, s, opts)
			must(err)
			var denyLink string
			var askedLinks []string
			resources, err := op.NewResourceManager(h, s, op.ResourceManagerOptions{Resources: opts.Resources,
				Privileges: func(_ context.Context, a op.ResourceAccess) (bool, error) {
					if a.Action == "link" {
						askedLinks = append(askedLinks, a.Identifier)
					}
					return a.Action != "link" || a.Identifier != denyLink, nil
				}})
			must(err)
			yes, no := true, false
			machine := op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_post"},
				ClientCredentialsScopes: []string{" reports ", "reports"}, Metadata: map[string]json.RawMessage{"tier": json.RawMessage(`"gold"`), "clientSecret": json.RawMessage(`"x"`)}}
			// Machine scopes need the configure privilege.
			denyScopes = true
			if _, err := manager.CreateClient(ctx, headers, machine); err == nil || err.Error() != http.StatusText(401) {
				t.Fatal("machine scopes were assigned without approval", err)
			}
			denyScopes = false
			if _, err := manager.CreateClient(ctx, nil, machine); err == nil {
				t.Fatal("a client was created without a session")
			}
			created, err := manager.CreateClient(ctx, headers, machine)
			must(err)
			raw, err := json.Marshal(created)
			must(err)
			if !strings.Contains(string(raw), `"client_credentials_scopes":["reports"]`) || !strings.Contains(string(raw), `"tier":"gold"`) || strings.Contains(string(raw), `"clientSecret"`) || created.ClientSecret == "" {
				t.Fatal("the administrative response lost the machine scopes", string(raw))
			}
			var storedScopes, metadata sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientCredentialsScopes","metadata" FROM "oauthClient" WHERE "clientId"=?`), created.ClientID).Scan(&storedScopes, &metadata))
			if !sameJSON(storedScopes.String, `["reports"]`) || !sameJSON(metadata.String, `{"tier":"gold"}`) {
				t.Fatal("the machine scopes or metadata were not stored", storedScopes, metadata)
			}
			// The machine client gets a token for its scope.
			form := url.Values{"grant_type": {"client_credentials"}, "client_id": {created.ClientID}, "client_secret": {created.ClientSecret}}
			req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != 200 || !strings.Contains(out.Body.String(), `"scope":"reports"`) {
				t.Fatal("the created machine client could not get a token", out.Code, out.Body.String())
			}
			for _, tc := range []struct {
				in   op.ClientCreation
				want string
			}{
				{op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "none"}, ClientCredentialsScopes: []string{"reports"}}, "public clients cannot be assigned client_credentials scopes"},
				{op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}}, ClientCredentialsScopes: []string{"reports"}}, "client_credentials_scopes requires the client_credentials grant"},
				{op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}}, ClientCredentialsScopes: []string{"openid"}}, "The following client_credentials scopes are invalid: openid"},
				{op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}}, ClientCredentialsScopes: []string{" "}}, "[body.client_credentials_scopes.0] Too small: expected string to have >=1 characters"},
			} {
				var oauth *auth.OAuthError
				var api *auth.APIError
				if _, err := manager.CreateClient(ctx, headers, tc.in); !(errors.As(err, &oauth) && oauth.Description == tc.want || errors.As(err, &api) && api.Message == tc.want) {
					t.Fatal("machine scopes were not checked", tc.want, err)
				}
			}
			// A browser client keeps its administrator settings, and its
			// default resources are linked.
			app, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}},
				SkipConsent: &yes, EnableEndSession: &yes, RequirePKCE: &no})
			must(err)
			var skip, end, pkce sql.NullBool
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "skipConsent","enableEndSession","requirePKCE" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&skip, &end, &pkce))
			if !skip.Bool || !end.Bool || !pkce.Valid || pkce.Bool || app.RequirePKCE == nil || *app.RequirePKCE {
				t.Fatal("the administrator settings were not stored", skip, end, pkce)
			}
			links := func(id string) int {
				var n int
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthClientResource" WHERE "clientId"=?`), id).Scan(&n))
				return n
			}
			if links(app.ClientID) != 1 {
				t.Fatal("the default resource was not linked", links(app.ClientID))
			}
			// Requested resources need WithResources and its link privilege.
			linked := op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, Resources: []string{"urn:billing"}}}
			if _, err := manager.CreateClient(ctx, headers, linked); err == nil || !strings.Contains(err.Error(), "requires ClientManager.WithResources") {
				t.Fatal("a resource was linked without the resource manager", err)
			}
			rows := func() (clients, links int) {
				t.Helper()
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthClient"`)).Scan(&clients))
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthClientResource"`)).Scan(&links))
				return
			}
			clientsBefore, linksBefore := rows()
			refusedResource := func(ids []string, status int, code, message string) {
				t.Helper()
				in := op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, Resources: ids}}
				_, err := manager.WithResources(resources).CreateClient(ctx, headers, in)
				var api *auth.APIError
				var oauth *auth.OAuthError
				if !(errors.As(err, &api) && api.Status == status && api.Code == code && api.Message == message ||
					errors.As(err, &oauth) && oauth.Status == status && oauth.Code == code && oauth.Description == message) {
					t.Fatal("a resource request was not refused", ids, err)
				}
				if c, l := rows(); c != clientsBefore || l != linksBefore {
					t.Fatal("a refused creation left rows", ids, c, l)
				}
			}
			refusedResource([]string{"not a uri"}, 400, "VALIDATION_ERROR", "[body.resources.0] resource must be an absolute URI")
			refusedResource([]string{"https://api.example.test/x#y"}, 400, "VALIDATION_ERROR", "[body.resources.0] resource must not contain a fragment")
			refusedResource([]string{"javascript:alert(1)"}, 400, "VALIDATION_ERROR", "[body.resources.0] resource cannot use javascript:, data:, or vbscript: scheme")
			refusedResource([]string{"urn:unknown"}, 400, "invalid_target", "requested resource urn:unknown does not exist")
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthResource" SET "disabled"=? WHERE "identifier"='urn:billing'`), true)
			must(err)
			refusedResource([]string{"urn:billing"}, 400, "invalid_target", "requested resource urn:billing is disabled")
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthResource" SET "disabled"=? WHERE "identifier"='urn:billing'`), false)
			must(err)
			// Each requested resource needs the link privilege.
			denyLink, askedLinks = "urn:billing", nil
			refusedResource([]string{"urn:reports", "urn:billing"}, 401, "unauthorized", "Unauthorized")
			if !slices.Contains(askedLinks, "urn:reports") || !slices.Contains(askedLinks, "urn:billing") {
				t.Fatal("the link privilege was not asked for each resource", askedLinks)
			}
			denyLink = ""
			withLinks, err := manager.WithResources(resources).CreateClient(ctx, headers, linked)
			must(err)
			if links(withLinks.ClientID) != 2 {
				t.Fatal("the requested and default resources were not both linked", links(withLinks.ClientID))
			}
			// Resources are set only at creation: an accepted update ignores them.
			_, err = manager.WithResources(resources).UpdateClient(ctx, headers, withLinks.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"resources": []string{"urn:extra"}, "client_name": "Linked"}})
			must(err)
			var linkedName string
			var extra int
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "name" FROM "oauthClient" WHERE "clientId"=?`), withLinks.ClientID).Scan(&linkedName))
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthClientResource" WHERE "clientId"=? AND "resourceId"='urn:extra'`), withLinks.ClientID).Scan(&extra))
			if c, l := rows(); linkedName != "Linked" || extra != 0 || links(withLinks.ClientID) != 2 || l != linksBefore+2 || c != clientsBefore+1 {
				t.Fatal("an update changed the client's resources", linkedName, extra, links(withLinks.ClientID), c, l)
			}
			// A public client created from server code gets no secret.
			public, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, TokenEndpointAuthMethod: "none"}})
			must(err)
			var publicSecret sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientSecret" FROM "oauthClient" WHERE "clientId"=?`), public.ClientID).Scan(&publicSecret))
			if public.ClientSecret != "" || publicSecret.Valid {
				t.Fatal("a public client was given a secret", public.ClientSecret, publicSecret)
			}
			// UpdateClient changes the administrator settings and metadata,
			// and a disabled client gets no tokens until it is enabled again.
			token := func() int {
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				return out.Code
			}
			// The response names the stored machine scopes the update kept.
			if disabled, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{Disabled: &yes}); err != nil || token() == 200 || !slices.Equal(disabled.ClientCredentialsScopes, []string{"reports"}) {
				t.Fatal("a disabled client still got a token or lost its machine scopes", err, disabled.ClientCredentialsScopes)
			}
			if _, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{Disabled: &no}); err != nil || token() != 200 {
				t.Fatal("an enabled client got no token", err)
			}
			updated, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"client_name": "Admin named", "token_endpoint_auth_method": "none"},
				SkipConsent: &no, Metadata: map[string]json.RawMessage{"tier": json.RawMessage(`"silver"`), "userId": json.RawMessage(`"x"`)}})
			must(err)
			var name, meta sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "name","metadata","skipConsent" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&name, &meta, &skip))
			if name.String != "Admin named" || !sameJSON(meta.String, `{"tier":"silver"}`) || skip.Bool || updated.SkipConsent == nil || *updated.SkipConsent {
				t.Fatal("the administrator update was not stored", name, meta, skip)
			}
			if raw, err := json.Marshal(updated); err != nil || !strings.Contains(string(raw), `"tier":"silver"`) || strings.Contains(string(raw), `"client_secret":`) || strings.Contains(string(raw), `"scope"`) {
				t.Fatal("the update response lost the metadata, carried a secret or named an empty scope", string(raw), err)
			}
			var method string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "tokenEndpointAuthMethod" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&method))
			if method != "client_secret_basic" {
				t.Fatal("an administrator update changed the authentication method", method)
			}
			if scoped, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"scope": "reports"}}); err != nil {
				t.Fatal(err)
			} else if raw, _ := json.Marshal(scoped); !strings.Contains(string(raw), `"scope":"reports"`) {
				t.Fatal("an update response did not name the stored scope", string(raw))
			}
			// An update naming nothing answers with the stored client and
			// writes nothing, even for a row the creation rules now refuse.
			past := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "oauthClient" ("id","clientId","userId","redirectUris","grantTypes","tokenEndpointAuthMethod","createdAt","updatedAt") VALUES ('legacy','legacy',?,?,?,'none',?,?)`),
				signed.User.ID, `[]`, `["authorization_code"]`, s.date(past), s.date(past))
			must(err)
			unchanged, err := manager.UpdateClient(ctx, headers, "legacy", op.ClientAdminUpdate{})
			var touched time.Time
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "updatedAt" FROM "oauthClient" WHERE "clientId"='legacy'`)).Scan(&touched))
			if raw, _ := json.Marshal(unchanged); err != nil || !strings.Contains(string(raw), `"client_id":"legacy"`) || !strings.Contains(string(raw), `"grant_types":["authorization_code"]`) ||
				!strings.Contains(string(raw), `"client_credentials_scopes":[]`) || !touched.Equal(past) {
				t.Fatal("an empty update wrote the client or failed", err, string(raw), touched)
			}
			var invalid *auth.OAuthError
			if _, err := manager.UpdateClient(ctx, headers, "legacy", op.ClientAdminUpdate{Disabled: &yes}); !errors.As(err, &invalid) || invalid.Code != "invalid_redirect_uri" {
				t.Fatal("a real change to an invalid client was not checked", err)
			}
			// A client without machine scopes still lists them, empty, beside
			// its registration fields.
			if raw, err := json.Marshal(app); err != nil || !strings.Contains(string(raw), `"client_credentials_scopes":[]`) || !strings.Contains(string(raw), `"client_id":"`+app.ClientID+`"`) || !strings.Contains(string(raw), `"redirect_uris":["https://app.example.test/cb"]`) {
				t.Fatal("the administrative response of a browser client is", string(raw), err)
			}
			// Metadata replaces the stored object; an empty object, or one
			// holding only reserved keys, leaves it as it is.
			stored := func() string {
				t.Helper()
				var m sql.NullString
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "metadata" FROM "oauthClient" WHERE "clientId"=?`), created.ClientID).Scan(&m))
				return m.String
			}
			for _, step := range []struct {
				metadata map[string]json.RawMessage
				want     string
			}{
				{map[string]json.RawMessage{"tier": json.RawMessage(`"gold"`), "region": json.RawMessage(`"eu"`)}, `{"tier":"gold","region":"eu"}`},
				{map[string]json.RawMessage{"tier": json.RawMessage(`"silver"`)}, `{"tier":"silver"}`},
				{map[string]json.RawMessage{}, `{"tier":"silver"}`},
				{map[string]json.RawMessage{"userId": json.RawMessage(`"x"`)}, `{"tier":"silver"}`},
			} {
				if _, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{Metadata: step.metadata}); err != nil || !sameJSON(stored(), step.want) {
					t.Fatal("updating metadata with", step.metadata, "stored", stored(), err)
				}
			}
			// The admin-only DPoP and end-session settings are stored, and a
			// DPoP-bound machine client needs a proof for its token.
			if ended, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{EnableEndSession: &no}); err != nil || ended.EnableEndSession == nil || *ended.EnableEndSession {
				t.Fatal("end session was not turned off", err)
			}
			if _, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{DPoPBoundAccessTokens: &yes}); err != nil {
				t.Fatal(err)
			}
			var bound, ending sql.NullBool
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "dpopBoundAccessTokens" FROM "oauthClient" WHERE "clientId"=?`), created.ClientID).Scan(&bound))
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "enableEndSession" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&ending))
			if !bound.Bool || ending.Bool {
				t.Fatal("the stored settings are", bound, ending)
			}
			if status := token(); status == 200 {
				t.Fatal("a DPoP-bound client got a token without a proof")
			}
			proved := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
			proved.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			proved.Header.Set("DPoP", newDPoPKey(t).proof(t, origin+"/api/auth/oauth2/token"))
			provedOut := httptest.NewRecorder()
			h.ServeHTTP(provedOut, proved)
			if provedOut.Code != 200 || !strings.Contains(provedOut.Body.String(), `"token_type":"DPoP"`) {
				t.Fatal("a DPoP-bound client did not get a token with a proof:", provedOut.Code, provedOut.Body.String())
			}
			// Machine scopes for a client left without the grant are refused.
			var problem *auth.OAuthError
			if _, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"grant_types": []string{"authorization_code"}, "redirect_uris": []string{"https://app.example.test/cb"}},
				ClientCredentialsScopes: []string{"reports"}}); !errors.As(err, &problem) || problem.Description != "client_credentials_scopes requires the client_credentials grant" {
				t.Fatal("machine scopes were accepted for a client without the grant", err)
			}
			// With DisableJWTPlugin, a created client's secret is stored
			// encrypted, so the token endpoint accepts it.
			hsOpts := op.Options{Scopes: []string{"openid", "reports"}, DisableJWTPlugin: true, ClientPrivileges: func(context.Context, op.ClientAccess) (bool, error) { return true, nil }}
			hsPlugin, err := op.New(hsOpts)
			must(err)
			hs, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("d", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{hsPlugin}, RateLimit: &off})
			must(err)
			hsManager, err := op.NewClientManager(hs, s, hsOpts)
			must(err)
			hsClient, err := hsManager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_post"},
				ClientCredentialsScopes: []string{"reports"}})
			must(err)
			hsForm := url.Values{"grant_type": {"client_credentials"}, "client_id": {hsClient.ClientID}, "client_secret": {hsClient.ClientSecret}}
			hsReq := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(hsForm.Encode()))
			hsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			hsOut := httptest.NewRecorder()
			hs.ServeHTTP(hsOut, hsReq)
			var hsSecret string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientSecret" FROM "oauthClient" WHERE "clientId"=?`), hsClient.ClientID).Scan(&hsSecret))
			if hsOut.Code != 200 || !strings.HasPrefix(hsSecret, "authn.v1.") {
				t.Fatal("a client created with DisableJWTPlugin could not authenticate or was not stored encrypted", hsOut.Code, hsOut.Body.String())
			}
			if _, err := op.NewClientManager(hs, s, op.Options{DisableJWTPlugin: true, Registration: op.RegistrationOptions{SecretStorage: "hashed"}}); err == nil {
				t.Fatal("a client manager accepted hashed secrets with DisableJWTPlugin")
			}
			// A scopes-only update goes through SetClientCredentialsScopes.
			if scoped, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{ClientCredentialsScopes: []string{}}); err != nil || len(scoped.ClientCredentialsScopes) != 0 {
				t.Fatal("a scopes-only update did not clear the machine scopes", scoped.ClientCredentialsScopes, err)
			} else if raw, _ := json.Marshal(scoped); strings.Contains(string(raw), `"scope"`) || !strings.Contains(string(raw), `"client_credentials_scopes":[]`) {
				t.Fatal("a scopes-only response named an empty scope or lost the machine scopes", string(raw))
			}

			// The administrative routes are server-only: their HTTP paths are
			// not routes.
			clientsNow, _ := rows()
			for _, r := range []struct{ method, path string }{{"POST", "/api/auth/admin/oauth2/create-client"}, {"PATCH", "/api/auth/admin/oauth2/update-client"}} {
				req := httptest.NewRequest(r.method, origin+r.path, strings.NewReader(`{"client_id":"`+app.ClientID+`","update":{"client_name":"x"},"redirect_uris":["https://app.example.test/cb"]}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", origin)
				req.Header.Set("Cookie", headers.Get("Cookie"))
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				if out.Code != 404 {
					t.Fatal("a server-only route answered over HTTP", r.path, out.Code)
				}
			}
			if c, _ := rows(); c != clientsNow {
				t.Fatal("an HTTP request created a client")
			}
			statusOf := func(err error) (int, string) {
				var api *auth.APIError
				if errors.As(err, &api) {
					return api.Status, api.Code
				}
				var oauth *auth.OAuthError
				if errors.As(err, &oauth) {
					return oauth.Status, oauth.Code
				}
				return 0, ""
			}
			storedName := func() string {
				t.Helper()
				var n sql.NullString
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "name" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&n))
				return n.String
			}
			// Without a session, as another account, without the update
			// privilege or from an impersonated session nothing changes.
			otherClient, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			otherSigned, err := otherClient.SignUpEmail(ctx, client.SignUpRequest{Name: "Other", Email: "other@admin.test", Password: "local admin test password"})
			must(err)
			otherHeaders := http.Header{"Cookie": {h.SessionCookie(*otherSigned.Token, true).String()}}
			named := map[string]any{"client_name": "Stolen"}
			if status, _ := statusOf(func() error {
				_, err := manager.UpdateClient(ctx, nil, app.ClientID, op.ClientAdminUpdate{SkipConsent: &yes})
				return err
			}()); status != 401 {
				t.Fatal("an update without a session was not refused", status)
			}
			if status, _ := statusOf(func() error {
				_, err := manager.UpdateClient(ctx, otherHeaders, app.ClientID, op.ClientAdminUpdate{Fields: named})
				return err
			}()); status != 401 {
				t.Fatal("another account updated the client", status)
			}
			denyUpdate = true
			if status, _ := statusOf(func() error {
				_, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Fields: named})
				return err
			}()); status != 401 {
				t.Fatal("an update without the privilege was not refused", status)
			}
			denyUpdate = false
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "impersonatedBy"='someone' WHERE "token"=?`), *signed.Token)
			must(err)
			if status, code := statusOf(func() error {
				_, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Fields: named})
				return err
			}()); status != 403 || code != "OWNER_SESSION_REQUIRED" {
				t.Fatal("an impersonated session updated the client", status, code)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "impersonatedBy"=NULL WHERE "token"=?`), *signed.Token)
			must(err)
			var skipped sql.NullBool
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "skipConsent" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&skipped))
			if storedName() != "Admin named" || skipped.Bool {
				t.Fatal("a refused update changed the client", storedName(), skipped)
			}
			// Another account may still set machine scopes when both
			// privileges approve, as another runtime allows.
			if granted, err := manager.UpdateClient(ctx, otherHeaders, created.ClientID, op.ClientAdminUpdate{ClientCredentialsScopes: []string{"reports"}}); err != nil || !slices.Equal(granted.ClientCredentialsScopes, []string{"reports"}) {
				t.Fatal("a scopes-only update by an approved account failed", err)
			}
			// The input is checked before the session, every issue at once.
			refusedInput := func(err error, message string) {
				t.Helper()
				var api *auth.APIError
				if !errors.As(err, &api) || api.Status != 400 || api.Code != "VALIDATION_ERROR" || api.Message != message {
					t.Fatalf("got %v, want VALIDATION_ERROR %q", err, message)
				}
			}
			_, err = manager.UpdateClient(ctx, nil, created.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"redirect_uris": []string{}}, ClientCredentialsScopes: []string{" "}})
			refusedInput(err, "[body.update.redirect_uris] Too small: expected array to have >=1 items; [body.update.client_credentials_scopes.0] Too small: expected string to have >=1 characters")
			_, err = manager.CreateClient(ctx, nil, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb#x"}, Contacts: []string{""}, Resources: []string{"audience"}},
				ClientCredentialsScopes: []string{" "}})
			refusedInput(err, "[body.redirect_uris.0] Redirect URI must not contain a fragment component; [body.contacts.0] Too small: expected string to have >=1 characters; "+
				"[body.client_credentials_scopes.0] Too small: expected string to have >=1 characters; [body.resources.0] resource must be an absolute URI")
			_, err = manager.CreateClient(ctx, nil, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, SubjectType: "bogus"}})
			refusedInput(err, `[body.subject_type] Invalid option: expected one of "public"|"pairwise"`)
			// Another account needs the scope privilege too, and cannot combine
			// machine scopes with other changes.
			denyScopes = true
			if status, _ := statusOf(func() error {
				_, err := manager.UpdateClient(ctx, otherHeaders, created.ClientID, op.ClientAdminUpdate{ClientCredentialsScopes: []string{}})
				return err
			}()); status != 401 {
				t.Fatal("another account cleared machine scopes without the privilege", status)
			}
			denyScopes = false
			if status, _ := statusOf(func() error {
				_, err := manager.UpdateClient(ctx, otherHeaders, created.ClientID, op.ClientAdminUpdate{ClientCredentialsScopes: []string{"reports"}, Fields: named})
				return err
			}()); status != 401 {
				t.Fatal("another account changed fields beside machine scopes", status)
			}
			var kept sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientCredentialsScopes" FROM "oauthClient" WHERE "clientId"=?`), created.ClientID).Scan(&kept))
			if !sameJSON(kept.String, `["reports"]`) {
				t.Fatal("a refused cross-owner update changed the machine scopes", kept)
			}
			// Without the scope privilege an owner cannot set machine scopes.
			denyScopes = true
			if status, _ := statusOf(func() error {
				_, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{ClientCredentialsScopes: []string{"reports"}, Fields: named})
				return err
			}()); status != 401 {
				t.Fatal("an owner set machine scopes without the privilege", status)
			}
			denyScopes = false
			// Dropping the client_credentials grant clears the machine scopes,
			// and adding it back leaves them empty.
			machineScopes := func() string {
				t.Helper()
				var v sql.NullString
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientCredentialsScopes" FROM "oauthClient" WHERE "clientId"=?`), created.ClientID).Scan(&v))
				return v.String
			}
			dropped, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"grant_types": []string{"authorization_code"}, "redirect_uris": []string{"https://app.example.test/cb"}}})
			if err != nil || len(dropped.ClientCredentialsScopes) != 0 || !sameJSON(machineScopes(), `[]`) {
				t.Fatal("dropping the grant kept the machine scopes", err, dropped.ClientCredentialsScopes, machineScopes())
			}
			if _, err := manager.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"grant_types": []string{"authorization_code", "client_credentials"}}}); err != nil || !sameJSON(machineScopes(), `[]`) {
				t.Fatal("adding the grant back restored machine scopes", err, machineScopes())
			}
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "oauthClient" ("id","clientId","redirectUris","tokenEndpointAuthMethod") VALUES ('operator-managed','operator-managed',?,'none')`), `["https://ops.example.test/cb"]`)
			must(err)
			var trusted *auth.OAuthError
			if _, err := manager.UpdateClient(ctx, headers, "operator-managed", op.ClientAdminUpdate{Fields: named}); !errors.As(err, &trusted) || trusted.Status != 400 || trusted.Code != "invalid_client" || trusted.Description != "trusted clients must be updated manually" {
				t.Fatal("a trusted client was updated", err)
			}
			if status, code := statusOf(func() error {
				_, err := manager.UpdateClient(ctx, headers, "absent", op.ClientAdminUpdate{Fields: named})
				return err
			}()); status != 404 || code != "not_found" {
				t.Fatal("an absent client was not reported", status, code)
			}
			// Creating needs the create privilege; a client reference owns the
			// client; the admin-only DPoP and subject settings are taken.
			denyCreate = true
			before, _ := rows()
			if status, _ := statusOf(func() error { _, err := manager.CreateClient(ctx, headers, linked); return err }()); status != 401 {
				t.Fatal("a creation without the privilege was not refused", status)
			}
			if c, _ := rows(); c != before {
				t.Fatal("a refused creation stored a client")
			}
			denyCreate = false
			var referenceErr error
			teamOpts := opts
			teamOpts.ClientReference = func(context.Context, op.RegistrationAccess) (string, error) { return "team", referenceErr }
			teamManager, err := op.NewClientManager(h, s, teamOpts)
			must(err)
			teamClient, err := teamManager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}}})
			must(err)
			var teamUser sql.NullString
			var teamReference string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "userId","referenceId" FROM "oauthClient" WHERE "clientId"=?`), teamClient.ClientID).Scan(&teamUser, &teamReference))
			if raw, _ := json.Marshal(teamClient); !strings.Contains(string(raw), `"reference_id":"team"`) || strings.Contains(string(raw), `"user_id"`) || teamUser.Valid || teamReference != "team" {
				t.Fatal("a referenced client was not owned by the team", string(raw), teamUser, teamReference)
			}
			referenceErr = errors.New("the directory is unavailable")
			before, _ = rows()
			if _, err := teamManager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}}}); err == nil {
				t.Fatal("a failing client reference created a client")
			}
			if c, _ := rows(); c != before {
				t.Fatal("a failing client reference stored a client")
			}
			settled, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, SubjectType: "pairwise", DPoPBoundAccessTokens: &yes}})
			must(err)
			var storedBound sql.NullBool
			var storedSubject sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "dpopBoundAccessTokens","subjectType" FROM "oauthClient" WHERE "clientId"=?`), settled.ClientID).Scan(&storedBound, &storedSubject))
			if raw, _ := json.Marshal(settled); !strings.Contains(string(raw), `"dpop_bound_access_tokens":true`) || !strings.Contains(string(raw), `"subject_type":"pairwise"`) || !storedBound.Bool || storedSubject.String != "pairwise" {
				t.Fatal("the admin-only creation settings were not taken", string(raw), storedBound, storedSubject)
			}
		})
	}
}

// A client created from server code with SkipConsent signs a signed-in
// owner straight in, and once UpdateClient turns it off the consent page
// opens; one created with RequirePKCE false authorizes and redeems without
// PKCE, while one created without the setting requires it.
func TestAdminClientBrowserSettings(t *testing.T) {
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
			opts := op.Options{Scopes: []string{"openid", "reports"}, Authorization: op.BrowserAuthorizationOptions{LoginPage: "/login", ConsentPage: "/consent"}}
			p, err := op.New(opts)
			must(err)
			const origin = "https://admin-browser.example.test"
			const callback = "https://app.example.test/cb"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("b", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			signed, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Admin", Email: "admin@browser.test", Password: "local admin test password"})
			must(err)
			cookie := h.SessionCookie(*signed.Token, true)
			headers := http.Header{"Cookie": {cookie.String()}}
			manager, err := op.NewClientManager(h, s, opts)
			must(err)
			yes, no := true, false
			relaxed, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{callback}}, SkipConsent: &yes, RequirePKCE: &no})
			must(err)
			strict, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{callback}}, SkipConsent: &yes})
			must(err)
			authorizeWith := func(clientID string, extra url.Values) *url.URL {
				t.Helper()
				q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {callback}, "scope": {"reports"}, "state": {"s"}}
				for k, v := range extra {
					q[k] = v
				}
				r := httptest.NewRequest("GET", origin+"/api/auth/oauth2/authorize?"+q.Encode(), nil)
				r.AddCookie(cookie)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				u, err := url.Parse(w.Header().Get("Location"))
				must(err)
				return u
			}
			authorize := func(clientID string) *url.URL { return authorizeWith(clientID, nil) }
			granted := authorize(relaxed.ClientID)
			code := granted.Query().Get("code")
			if granted.Host != "app.example.test" || code == "" {
				t.Fatal("a skip-consent client without PKCE did not get a code:", granted)
			}
			form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}}
			r := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetBasicAuth(relaxed.ClientID, relaxed.ClientSecret)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || !strings.Contains(w.Body.String(), "access_token") {
				t.Fatal("a code issued without PKCE did not redeem without a verifier:", w.Code, w.Body.String())
			}
			if refused := authorize(strict.ClientID); refused.Query().Get("code") != "" || refused.Query().Get("error") == "" {
				t.Fatal("a client that requires PKCE got a code without it:", refused)
			}
			// PKCE uses S256 only, and the code redeems only with its verifier.
			verifier := strings.Repeat("k", 64)
			sum := sha256.Sum256([]byte(verifier))
			if refused := authorizeWith(strict.ClientID, url.Values{"code_challenge": {verifier}, "code_challenge_method": {"plain"}}); refused.Query().Get("code") != "" || refused.Query().Get("error") != "invalid_request" {
				t.Fatal("a plain PKCE challenge was accepted:", refused)
			}
			challenged := authorizeWith(strict.ClientID, url.Values{"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}})
			if challenged.Query().Get("code") == "" {
				t.Fatal("an S256 challenge did not get a code:", challenged)
			}
			redeem := func(code, verifier string) (int, string) {
				t.Helper()
				form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}}
				if verifier != "" {
					form.Set("code_verifier", verifier)
				}
				r := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.SetBasicAuth(strict.ClientID, strict.ClientSecret)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w.Code, w.Body.String()
			}
			if status, body := redeem(challenged.Query().Get("code"), ""); status != 400 {
				t.Fatal("a code was redeemed without its verifier:", status, body)
			}
			if status, body := redeem(challenged.Query().Get("code"), strings.Repeat("w", 64)); status != 400 || !strings.Contains(body, "invalid_grant") {
				t.Fatal("a code was redeemed with a wrong verifier:", status, body)
			}
			if status, body := redeem(challenged.Query().Get("code"), verifier); status != 200 || !strings.Contains(body, "access_token") {
				t.Fatal("a code was not redeemed with its verifier:", status, body)
			}
			// A public client always needs PKCE, even when created without it.
			public, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{callback}, TokenEndpointAuthMethod: "none"}, SkipConsent: &yes, RequirePKCE: &no})
			must(err)
			if refused := authorize(public.ClientID); refused.Query().Get("code") != "" || refused.Query().Get("error") == "" {
				t.Fatal("a public client got a code without PKCE:", refused)
			}
			if _, err := manager.UpdateClient(ctx, headers, relaxed.ClientID, op.ClientAdminUpdate{SkipConsent: &no}); err != nil {
				t.Fatal(err)
			}
			if page := authorize(relaxed.ClientID); page.Path != "/consent" {
				t.Fatal("turning SkipConsent off did not open the consent page:", page)
			}
		})
	}
}
