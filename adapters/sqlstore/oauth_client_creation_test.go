package sqlstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// A signed-in user creates an application through /oauth2/create-client
// while dynamic registration stays disabled. The issuer's grants and scopes
// bound the request, the registration ceiling and PKCE setting do not
// apply, and fields an owner cannot set are dropped.
func TestOAuthClientCreation(t *testing.T) {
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
			optional := false
			var deny bool
			var reference string
			var referenceErr error
			p, err := op.New(op.Options{Scopes: []string{"openid", "reports", "extra"}, GrantTypes: []string{"authorization_code", "client_credentials"}, PairwiseSecret: strings.Repeat("p", 32),
				Registration: op.RegistrationOptions{DefaultScopes: []string{"openid"}, AllowedScopes: []string{"openid"}, RequirePKCE: &optional, DefaultApplicationType: "native",
					MayCreate:       func(context.Context, op.RegistrationAccess) (bool, error) { return !deny, nil },
					ClientReference: func(context.Context, op.RegistrationAccess) (string, error) { return reference, referenceErr }},
				Authorization: op.BrowserAuthorizationOptions{LoginPage: "/login", ConsentPage: "/consent"}})
			must(err)
			const origin = "https://create.example.test"
			off := false
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("c", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p, signing}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			m := op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, Scope: "reports extra"}
			post := func(cookie string, body map[string]any) *httptest.ResponseRecorder {
				raw, _ := json.Marshal(body)
				r := httptest.NewRequest("POST", origin+"/api/auth/oauth2/create-client", bytes.NewReader(raw))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", origin)
				if cookie != "" {
					r.Header.Set("Cookie", cookie)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			if w := post("", map[string]any{"redirect_uris": m.RedirectURIs}); w.Code != 401 || !strings.Contains(w.Body.String(), `"code":"UNAUTHORIZED"`) {
				t.Fatal("an anonymous caller created a client", w.Code, w.Body.String())
			}
			signed, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@create.test", Password: "local creation test password"})
			must(err)
			cookie := h.SessionCookie(*signed.Token, true).String()
			if _, err := owner.RegisterOAuthClient(ctx, m); err == nil {
				t.Fatal("dynamic registration was open")
			}
			app, err := owner.CreateOAuthClient(ctx, m)
			must(err)
			if app.ClientID == "" || app.ClientSecret == "" || app.TokenEndpointAuthMethod != "client_secret_basic" || app.ApplicationType != "web" || app.Scope != "reports extra" || app.UserID != signed.User.ID {
				t.Fatal("the created client lost its defaults or scopes", app)
			}
			// Without grant types the client gets the code grant and response
			// type, and its redirect URIs are returned and stored.
			var storedRedirects string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "redirectUris" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&storedRedirects))
			if !slices.Equal(app.GrantTypes, []string{"authorization_code"}) || !slices.Equal(app.ResponseTypes, []string{"code"}) ||
				!slices.Equal(app.RedirectURIs, m.RedirectURIs) || !sameJSON(storedRedirects, `["https://app.example.test/cb"]`) {
				t.Fatal("the default grant, response type or redirect URIs were wrong", app.GrantTypes, app.ResponseTypes, app.RedirectURIs, storedRedirects)
			}
			rowCount := func() int {
				var n int
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthClient"`)).Scan(&n))
				return n
			}
			refusal := func(w *httptest.ResponseRecorder, status int, code, message string) {
				t.Helper()
				var reply struct {
					Code, Message, Error string
					Description          string `json:"error_description"`
				}
				must(json.Unmarshal(w.Body.Bytes(), &reply))
				if w.Code != status || reply.Code+reply.Error != code || reply.Message+reply.Description != message {
					t.Fatalf("got %d %s, want %d %s %q", w.Code, w.Body.String(), status, code, message)
				}
			}
			before := rowCount()
			refusal(post(cookie, map[string]any{}), 400, "invalid_redirect_uri", "Redirect URIs are required for authorization_code and implicit grant types")
			refusal(post(cookie, map[string]any{"redirect_uris": m.RedirectURIs, "token_endpoint_auth_method": "client_secret_jwt"}), 400, "invalid_client_metadata", "unsupported token_endpoint_auth_method client_secret_jwt")
			// The body's members are checked before the session, every issue
			// at once, with another runtime's messages.
			const bodyIssues = "[body.redirect_uris.0] Redirect URI must not contain a fragment component; [body.redirect_uris.1] URL cannot use javascript:, data:, or vbscript: scheme; " +
				"[body.client_name] Invalid input: expected string, received number; [body.contacts.0] Too small: expected string to have >=1 characters; " +
				"[body.backchannel_logout_uri] Redirect URI must use HTTPS (HTTP allowed only for loopback hosts); " +
				"[body.token_endpoint_auth_method] Too small: expected string to have >=1 characters; " + `[body.application_type] Invalid option: expected one of "web"|"native"; ` +
				`[body.grant_types] Too small: expected array to have >=1 items; [body.response_types.0] Invalid input: expected "code"`
			malformed := map[string]any{"redirect_uris": []string{"https://app.example.test/cb#x", "javascript:alert(1)"}, "client_name": 5, "contacts": []string{""},
				"backchannel_logout_uri": "http://client.example.test/logout", "token_endpoint_auth_method": "  ", "application_type": "desktop", "grant_types": []string{}, "response_types": []string{"token"}}
			refusal(post(cookie, malformed), 400, "VALIDATION_ERROR", bodyIssues)
			refusal(post("", malformed), 400, "VALIDATION_ERROR", bodyIssues)
			refusal(post(cookie, map[string]any{"redirect_uris": []string{}}), 400, "VALIDATION_ERROR", "[body.redirect_uris] Too small: expected array to have >=1 items")
			// An unparseable URI fails the format and the parse; an http
			// logout URL with a fragment fails both rules.
			refusal(post(cookie, map[string]any{"redirect_uris": []string{"relative/cb"}}), 400, "VALIDATION_ERROR", "[body.redirect_uris.0] Invalid URL; [body.redirect_uris.0] URL must be parseable")
			refusal(post(cookie, map[string]any{"redirect_uris": m.RedirectURIs, "backchannel_logout_uri": "http://client.example.test/logout#x"}), 400, "VALIDATION_ERROR",
				"[body.backchannel_logout_uri] Redirect URI must not contain a fragment component; [body.backchannel_logout_uri] Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)")
			if rowCount() != before {
				t.Fatal("a refused creation stored a client")
			}
			// An empty response_types list has no minimum.
			if w := post(cookie, map[string]any{"grant_types": []string{"client_credentials"}, "response_types": []string{}}); w.Code != 201 {
				t.Fatal("an empty response_types list was refused", w.Code, w.Body.String())
			}
			// client_secret_post returns its secret once; private_key_jwt
			// returns only a client ID and stores no secret.
			posted, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: m.RedirectURIs, TokenEndpointAuthMethod: "client_secret_post"})
			if err != nil || posted.ClientSecret == "" || posted.TokenEndpointAuthMethod != "client_secret_post" {
				t.Fatal("a client_secret_post client did not get its secret", posted, err)
			}
			keyed, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: m.RedirectURIs, TokenEndpointAuthMethod: "private_key_jwt",
				JWKS: json.RawMessage(`{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","use":"sig","alg":"ES256","kid":"one"}]}`)})
			var keyedSecret sql.NullString
			if err == nil {
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientSecret" FROM "oauthClient" WHERE "clientId"=?`), keyed.ClientID).Scan(&keyedSecret))
			}
			if err != nil || keyed.ClientSecret != "" || keyed.TokenEndpointAuthMethod != "private_key_jwt" || keyedSecret.Valid {
				t.Fatal("a private_key_jwt client got a secret", keyed, keyedSecret, err)
			}
			var scopes, pkce sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "scopes","requirePKCE" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&scopes, &pkce))
			if !sameJSON(scopes.String, `["reports","extra"]`) || pkce.Valid && pkce.String != "" && pkce.String != "1" && pkce.String != "true" {
				t.Fatal("the stored client took the registration ceiling or PKCE setting", scopes, pkce)
			}
			// The name, method and application type are taken as sent: a
			// public client gets no secret, and a native loopback callback
			// is refused for a web client.
			public, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: []string{"http://127.0.0.1:8080/cb"}, Name: ptrString("Desktop"),
				TokenEndpointAuthMethod: "none", ApplicationType: "native"})
			must(err)
			if public.ClientSecret != "" || public.TokenEndpointAuthMethod != "none" || public.ApplicationType != "native" || public.Name == nil || *public.Name != "Desktop" {
				t.Fatal("the created client did not take its name, method and type", public)
			}
			if _, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: []string{"http://127.0.0.1:8080/cb"}, ApplicationType: "web"}); err == nil {
				t.Fatal("a web client took a loopback callback")
			}
			if w := post(cookie, map[string]any{"redirect_uris": m.RedirectURIs}); w.Code != 201 || strings.Contains(w.Body.String(), `"scope"`) {
				t.Fatal("a client created without a scope named one", w.Code, w.Body.String())
			}
			// Without a scope the client may request every configured scope.
			open, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: m.RedirectURIs})
			must(err)
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "scopes" FROM "oauthClient" WHERE "clientId"=?`), open.ClientID).Scan(&scopes))
			if scopes.Valid {
				t.Fatal("a client created without a scope stored a scope list", scopes)
			}
			// At authorize, a client with a scope list asks only for its own
			// scopes, and one without asks for any configured scope.
			challenge := sha256.Sum256([]byte(strings.Repeat("v", 64)))
			authorize := func(id, scope string) *url.URL {
				t.Helper()
				q := url.Values{"client_id": {id}, "response_type": {"code"}, "redirect_uri": {m.RedirectURIs[0]}, "scope": {scope}, "state": {"saved"},
					"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}
				req := httptest.NewRequest("GET", origin+"/api/auth/oauth2/authorize?"+q.Encode(), nil)
				req.Header.Set("Cookie", cookie)
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				u, err := url.Parse(out.Header().Get("Location"))
				must(err)
				if out.Code != 302 {
					t.Fatal("authorize did not redirect", out.Code, out.Body.String())
				}
				return u
			}
			if u := authorize(app.ClientID, "openid"); u.Host != "app.example.test" || u.Query().Get("error") != "invalid_scope" || u.Query().Get("state") != "saved" {
				t.Fatal("a scope outside the client's list was not refused", u)
			}
			if u := authorize(open.ClientID, "openid reports extra"); u.Path != "/consent" || u.Query().Get("client_id") != open.ClientID {
				t.Fatal("a client without a scope list was limited", u)
			}
			// A machine client may be created; unsupported grants and scopes
			// outside the issuer's are refused; owner-only fields are dropped.
			if machine, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}}); err != nil || machine.ClientSecret == "" {
				t.Fatal("a machine client was refused", err)
			}
			var problem *auth.APIError
			if _, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"refresh_token"}}); !errors.As(err, &problem) || problem.Code != "invalid_client_metadata" || problem.Message != "unsupported grant_type refresh_token" {
				t.Fatal("an unsupported grant was not refused", err)
			}
			if _, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: m.RedirectURIs, Scope: "write"}); !errors.As(err, &problem) || problem.Code != "invalid_scope" || problem.Message != "cannot request scope write" {
				t.Fatal("a scope outside the issuer's was not refused", err)
			}
			w := post(cookie, map[string]any{"redirect_uris": m.RedirectURIs, "skip_consent": true, "subject_type": "pairwise", "resources": []string{"urn:x"},
				"grant_types": []string{"authorization_code", "client_credentials"}, "client_credentials_scopes": []string{"reports"}})
			var dropped struct {
				ClientID string `json:"client_id"`
			}
			must(json.Unmarshal(w.Body.Bytes(), &dropped))
			var skip sql.NullBool
			var subject, machineScopes, metadata sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "skipConsent","subjectType","clientCredentialsScopes","metadata" FROM "oauthClient" WHERE "clientId"=?`), dropped.ClientID).Scan(&skip, &subject, &machineScopes, &metadata))
			if w.Code != 201 || w.Header().Get("Cache-Control") != "no-store" || skip.Bool || subject.String == "pairwise" {
				t.Fatal("owner-only fields were not dropped", w.Code, w.Body.String(), skip)
			}
			if (machineScopes.Valid && !sameJSON(machineScopes.String, `[]`)) || strings.Contains(metadata.String, "client_credentials_scopes") || strings.Contains(w.Body.String(), `"reports"`) {
				t.Fatal("an owner chose machine scopes at creation", machineScopes, metadata, w.Body.String())
			}
			// A client reference makes the creator's team the owner.
			reference = "team"
			team, err := owner.CreateOAuthClient(ctx, m)
			must(err)
			var teamUser sql.NullString
			var teamReference string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "userId","referenceId" FROM "oauthClient" WHERE "clientId"=?`), team.ClientID).Scan(&teamUser, &teamReference))
			if team.ReferenceID != "team" || team.UserID != "" || teamUser.Valid || teamReference != "team" {
				t.Fatal("a team client was not owned by the team", team.ReferenceID, team.UserID, teamUser, teamReference)
			}
			var clients int
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthClient"`)).Scan(&clients))
			referenceErr = errors.New("the directory is unavailable")
			if _, err := owner.CreateOAuthClient(ctx, m); err == nil {
				t.Fatal("a failing client reference created a client")
			}
			var after int
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthClient"`)).Scan(&after))
			if after != clients {
				t.Fatal("a failing client reference stored a client")
			}
			reference, referenceErr = "", nil
			deny = true
			if w := post(cookie, map[string]any{"redirect_uris": m.RedirectURIs}); w.Code != 401 || w.Body.Len() != 0 {
				t.Fatal("a refused creation answered with a body", w.Code, w.Body.String())
			}
		})
	}
}

// sameJSON compares a stored JSON column with want, ignoring the spacing
// PostgreSQL and MySQL add.
func sameJSON(stored, want string) bool {
	var a, b any
	return json.Unmarshal([]byte(stored), &a) == nil && json.Unmarshal([]byte(want), &b) == nil && reflect.DeepEqual(a, b)
}

func ptrString(s string) *string { return &s }
