package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// An owner replaces registration fields through /oauth2/update-client: the
// merged registration passes the creation rules, fields an owner cannot
// change are ignored, another owner and trusted clients are refused, and a
// client without the machine grant loses its machine scopes.
func TestOAuthClientUpdate(t *testing.T) {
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
			opts := op.Options{Scopes: []string{"openid", "reports", "extra"}, ImmutableClientIDs: []string{"trusted"},
				Registration: op.RegistrationOptions{AllowHTTPRedirect: func(u *url.URL) bool { return u.Hostname() == "dev.example.test" }}}
			p, err := op.New(opts)
			must(err)
			const origin = "https://update.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("u", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			account := func(email string) (*client.Client, string) {
				t.Helper()
				c, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
				must(err)
				signed, err := c.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: email, Password: "local update test password"})
				must(err)
				return c, h.SessionCookie(*signed.Token, true).String()
			}
			owner, cookie := account("owner@update.test")
			_, other := account("other@update.test")
			app, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, Scope: "reports",
				GrantTypes: []string{"authorization_code", "client_credentials"}})
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "clientCredentialsScopes"=? WHERE "clientId"=?`), `["reports"]`, app.ClientID)
			must(err)
			post := func(cookie string, body map[string]any) *httptest.ResponseRecorder {
				raw, _ := json.Marshal(body)
				r := httptest.NewRequest("POST", origin+"/api/auth/oauth2/update-client", bytes.NewReader(raw))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", origin)
				if cookie != "" {
					r.Header.Set("Cookie", cookie)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			stored := func(column string) string {
				t.Helper()
				var v *string
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "`+column+`" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&v))
				if v == nil {
					return ""
				}
				return *v
			}
			for _, tc := range []struct {
				cookie string
				body   map[string]any
				status int
				want   string
			}{
				{cookie, map[string]any{"client_id": app.ClientID, "update": "x"}, 400, `"message":"[body.update] Invalid input: expected object, received string"`},
				// The update's members are checked before the session, every
				// issue at once, and client_id first.
				{"", map[string]any{"client_id": 5, "update": map[string]any{"redirect_uris": []string{}, "contacts": []string{"ops@example.test", ""}, "client_name": false,
					"application_type": "desktop", "grant_types": []string{" "}, "response_types": []string{"token"}, "post_logout_redirect_uris": []string{"https://app.example.test/out#x"},
					"backchannel_logout_session_required": "yes", "token_endpoint_auth_method": "none"}}, 400,
					`"message":"[body.client_id] Invalid input: expected string, received number; [body.update.redirect_uris] Too small: expected array to have \u003e=1 items; ` +
						`[body.update.client_name] Invalid input: expected string, received boolean; [body.update.contacts.1] Too small: expected string to have \u003e=1 characters; ` +
						`[body.update.post_logout_redirect_uris.0] Redirect URI must not contain a fragment component; ` +
						`[body.update.backchannel_logout_session_required] Invalid input: expected boolean, received string; ` +
						`[body.update.application_type] Invalid option: expected one of \"web\"|\"native\"; ` +
						`[body.update.grant_types.0] Too small: expected string to have \u003e=1 characters; [body.update.response_types.0] Invalid input: expected \"code\""`},
				{"", map[string]any{"client_id": app.ClientID, "update": map[string]any{}}, 401, ""},
				{other, map[string]any{"client_id": app.ClientID, "update": map[string]any{"client_name": "Stolen"}}, 401, ""},
				{cookie, map[string]any{"client_id": "trusted", "update": map[string]any{"client_name": "X"}}, 400, `"error_description":"trusted clients must be updated manually"`},
				{cookie, map[string]any{"client_id": "absent", "update": map[string]any{"client_name": "X"}}, 404, `"error":"not_found"`},
				{cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{"scope": "write"}}, 400, `"error_description":"cannot request scope write"`},
				{cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{"redirect_uris": []string{"http://example.test/cb"}}}, 400, `"error":"invalid_redirect_uri"`},
			} {
				if w := post(tc.cookie, tc.body); w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) {
					t.Fatal("an update was not refused as expected", tc.body, w.Code, w.Body.String())
				}
			}
			// An allowed update writes the merged fields and ignores the
			// fields an owner cannot change.
			w := post(cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{
				"client_name": "Reports", "redirect_uris": []string{"https://app.example.test/new"}, "scope": "reports extra",
				"skip_consent": true, "token_endpoint_auth_method": "none", "client_credentials_scopes": []string{"extra"}}})
			var updated map[string]any
			must(json.Unmarshal(w.Body.Bytes(), &updated))
			if w.Code != 200 || updated["client_name"] != "Reports" || updated["scope"] != "reports extra" || updated["client_secret"] != nil {
				t.Fatal("the update was not applied", w.Code, w.Body.String())
			}
			if !sameJSON(stored("redirectUris"), `["https://app.example.test/new"]`) || !sameJSON(stored("scopes"), `["reports","extra"]`) || stored("tokenEndpointAuthMethod") != "client_secret_basic" ||
				!sameJSON(stored("clientCredentialsScopes"), `["reports"]`) || stored("skipConsent") == "1" || stored("skipConsent") == "true" {
				t.Fatal("the stored client did not take only the owner's fields", stored("redirectUris"), stored("scopes"), stored("clientCredentialsScopes"))
			}
			// Dropping the machine grant clears the machine scopes.
			if w := post(cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{"grant_types": []string{"authorization_code"}}}); w.Code != 200 || !sameJSON(stored("clientCredentialsScopes"), `[]`) {
				t.Fatal("dropping the machine grant kept the machine scopes", w.Code, w.Body.String(), stored("clientCredentialsScopes"))
			}
			// An empty update returns the client unchanged.
			if w := post(cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{"disabled": true}}); w.Code != 200 || stored("disabled") == "1" || stored("disabled") == "true" {
				t.Fatal("an update of ignored fields changed the client", w.Code, w.Body.String())
			}
			// An HTTP redirect or post-logout URI on an approved host is
			// accepted; one on another host or with credentials is refused and
			// leaves the client unchanged.
			if w := post(cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{"redirect_uris": []string{"http://dev.example.test/cb"}, "post_logout_redirect_uris": []string{"http://dev.example.test/out"}}}); w.Code != 200 ||
				!sameJSON(stored("redirectUris"), `["http://dev.example.test/cb"]`) || !sameJSON(stored("postLogoutRedirectUris"), `["http://dev.example.test/out"]`) {
				t.Fatal("an approved HTTP host was refused on update", w.Code, w.Body.String())
			}
			for field, tc := range map[string]struct{ uri, message string }{
				"redirect_uris":              {"http://user@dev.example.test/cb", "redirect URI must not include credentials or a fragment: http://user@dev.example.test/cb"},
				"post_logout_redirect_uris":  {"http://example.test/out", "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts): http://example.test/out"},
				"post_logout_redirect_uris ": {"http://user@dev.example.test/out", "redirect URI must not include credentials or a fragment: http://user@dev.example.test/out"},
			} {
				w := post(cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{strings.TrimSpace(field): []string{tc.uri}}})
				if w.Code != 400 || !strings.Contains(w.Body.String(), `"error":"invalid_redirect_uri"`) || !strings.Contains(w.Body.String(), tc.message) ||
					!sameJSON(stored("redirectUris"), `["http://dev.example.test/cb"]`) || !sameJSON(stored("postLogoutRedirectUris"), `["http://dev.example.test/out"]`) {
					t.Fatal("an unapproved redirect was not refused on update", field, w.Code, w.Body.String())
				}
			}
			// Adding the machine grant back does not restore its scopes.
			if w := post(cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{"grant_types": []string{"authorization_code", "client_credentials"}}}); w.Code != 200 || !sameJSON(stored("clientCredentialsScopes"), `[]`) {
				t.Fatal("adding the machine grant back restored its scopes", w.Code, w.Body.String(), stored("clientCredentialsScopes"))
			}
			// Keys, the subject type, DPoP binding and the secret are ignored,
			// and fields an update omits keep their values.
			secret, jwksURI, subject, dpop := stored("clientSecret"), stored("jwksUri"), stored("subjectType"), stored("dpopBoundAccessTokens")
			if w := post(cookie, map[string]any{"client_id": app.ClientID, "update": map[string]any{"client_name": "Renamed",
				"jwks": map[string]any{"keys": []any{}}, "jwks_uri": "https://keys.example.test/jwks", "subject_type": "pairwise", "dpop_bound_access_tokens": true, "client_secret": "chosen"}}); w.Code != 200 {
				t.Fatal("an update with ignored fields was refused", w.Code, w.Body.String())
			}
			if stored("name") != "Renamed" || stored("clientSecret") != secret || stored("jwksUri") != jwksURI || stored("subjectType") != subject || stored("dpopBoundAccessTokens") != dpop ||
				!sameJSON(stored("redirectUris"), `["http://dev.example.test/cb"]`) || !sameJSON(stored("scopes"), `["reports","extra"]`) {
				t.Fatal("an update changed an ignored or omitted field", stored("clientSecret") != secret, stored("jwksUri"), stored("subjectType"), stored("dpopBoundAccessTokens"), stored("redirectUris"), stored("scopes"))
			}
			// Server code updating through ClientManager follows the same
			// redirect rule.
			manager, err := op.NewClientManager(h, s, opts)
			must(err)
			headers := http.Header{"Cookie": {cookie}}
			if _, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"post_logout_redirect_uris": []string{"http://dev.example.test/manager"}}}); err != nil ||
				!sameJSON(stored("postLogoutRedirectUris"), `["http://dev.example.test/manager"]`) {
				t.Fatal("ClientManager refused an approved HTTP host", err, stored("postLogoutRedirectUris"))
			}
			var refusal *auth.OAuthError
			if _, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"redirect_uris": []string{"http://other.example.test/cb"}}}); !errors.As(err, &refusal) || refusal.Status != 400 ||
				refusal.Code != "invalid_redirect_uri" || !strings.Contains(refusal.Description, "http://other.example.test/cb") || !sameJSON(stored("redirectUris"), `["http://dev.example.test/cb"]`) {
				t.Fatal("ClientManager accepted an unapproved HTTP host", err, stored("redirectUris"))
			}
		})
	}
}

// A client owned by a team reference is updated by any member of that team
// and refused with 401 for another team; a ClientPrivileges refusal of
// update answers 401 and changes nothing; an impersonated session answers
// 403 OWNER_SESSION_REQUIRED.
func TestOAuthClientUpdateOwnership(t *testing.T) {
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
			var denyUpdate bool
			p, err := op.New(op.Options{Scopes: []string{"openid", "reports"},
				Registration: op.RegistrationOptions{ClientReference: func(_ context.Context, a op.RegistrationAccess) (string, error) {
					if strings.HasSuffix(a.User.Email, "@team-b.test") {
						return "team-b", nil
					}
					return "team-a", nil
				}},
				ClientPrivileges: func(_ context.Context, a op.ClientAccess) (bool, error) {
					return !(denyUpdate && a.Action == "update"), nil
				}})
			must(err)
			admin, err := auth.NewAdmin(auth.AdminOptions{})
			must(err)
			const origin = "https://team-update.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("t", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p, admin}, RateLimit: &off})
			must(err)
			account := func(email string) (*client.Client, string, string) {
				t.Helper()
				c, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
				must(err)
				signed, err := c.SignUpEmail(ctx, client.SignUpRequest{Name: "Member", Email: email, Password: "local update test password"})
				must(err)
				return c, h.SessionCookie(*signed.Token, true).String(), *signed.Token
			}
			alice, _, _ := account("alice@team-a.test")
			_, bob, bobToken := account("bob@team-a.test")
			_, carol, _ := account("carol@team-b.test")
			app, err := alice.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, Scope: "reports"})
			must(err)
			if app.ReferenceID != "team-a" {
				t.Fatal("the client is not owned by the team", app.ReferenceID)
			}
			update := func(cookie, name string) *httptest.ResponseRecorder {
				t.Helper()
				raw, _ := json.Marshal(map[string]any{"client_id": app.ClientID, "update": map[string]any{"client_name": name}})
				r := httptest.NewRequest("POST", origin+"/api/auth/oauth2/update-client", bytes.NewReader(raw))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", origin)
				r.Header.Set("Cookie", cookie)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			name := func() string {
				t.Helper()
				var v sql.NullString
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "name" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&v))
				return v.String
			}
			if w := update(bob, "Team app"); w.Code != 200 || name() != "Team app" {
				t.Fatal("a team member could not update the team's client", w.Code, w.Body.String())
			}
			if w := update(carol, "Taken"); w.Code != 401 || name() != "Team app" {
				t.Fatal("another team updated the client", w.Code, w.Body.String())
			}
			denyUpdate = true
			if w := update(bob, "Denied"); w.Code != 401 || name() != "Team app" {
				t.Fatal("a refused update changed the client", w.Code, w.Body.String())
			}
			denyUpdate = false
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "impersonatedBy"=? WHERE "token"=?`), "someone-else", bobToken)
			must(err)
			if w := update(bob, "Impersonated"); w.Code != 403 || !strings.Contains(w.Body.String(), "OWNER_SESSION_REQUIRED") || name() != "Team app" {
				t.Fatal("an impersonated session updated the client", w.Code, w.Body.String())
			}
		})
	}
}
