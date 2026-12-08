package sqlstore

import (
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
	"github.com/Plain-Org/plain-auth/plugins/cimd"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// A client a member creates or registers with a session belongs to the
// organization ClientReference returns, and one registered with an initial
// access token belongs to the reference its validation returns. Open
// registration, a metadata document, an initial token without a reference,
// and a reference without ClientReference leave a client with no owner:
// the client endpoints never list it and answer 401 to reading, updating,
// disabling, deleting and rotating it, and only its machine scopes can be
// changed.
func TestOrganizationOwnedClients(t *testing.T) {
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
			const origin = "https://owned-clients.example.test"
			off := false
			host := func(reference bool) (*auth.Auth, op.Options) {
				t.Helper()
				opts := op.Options{Scopes: []string{"openid", "reports"}, Extensions: []op.Extension{{ClientDiscoveries: []op.ClientDiscovery{discovery}}},
					Authorization: op.BrowserAuthorizationOptions{LoginPage: "/login", ConsentPage: "/consent"},
					Registration: op.RegistrationOptions{Enabled: true, AllowUnauthenticated: true,
						ValidateInitialToken: func(_ context.Context, token string, _ http.Header, _ op.RegistrationMetadata) (*op.InitialAuthorization, error) {
							switch token {
							case "org-token":
								return &op.InitialAuthorization{ReferenceID: "org-b"}, nil
							case "anon-token":
								return &op.InitialAuthorization{}, nil
							}
							return nil, nil
						}},
					ClientPrivileges: func(context.Context, op.ClientAccess) (bool, error) { return true, nil }}
				if reference {
					opts.ClientReference = func(context.Context, op.RegistrationAccess) (string, error) { return "org-a", nil }
				}
				p, err := op.New(opts)
				must(err)
				h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("o", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
				must(err)
				return h, opts
			}
			h, opts := host(true)
			sdk, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			signed, err := sdk.SignUpEmail(ctx, client.SignUpRequest{Name: "Member", Email: "member@owned.test", Password: "local owned clients password"})
			must(err)
			cookie := h.SessionCookie(*signed.Token, true).String()
			send := func(h *auth.Auth, method, path, cookie, authorization string, body any) (int, map[string]any) {
				t.Helper()
				var reader *strings.Reader
				if body != nil {
					raw, _ := json.Marshal(body)
					reader = strings.NewReader(string(raw))
				} else {
					reader = strings.NewReader("")
				}
				req := httptest.NewRequest(method, origin+"/api/auth"+path, reader)
				if body != nil {
					req.Header.Set("Content-Type", "application/json")
				}
				req.Header.Set("Origin", origin)
				if cookie != "" {
					req.Header.Set("Cookie", cookie)
				}
				if authorization != "" {
					req.Header.Set("Authorization", authorization)
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var reply map[string]any
				_ = json.Unmarshal(out.Body.Bytes(), &reply)
				return out.Code, reply
			}
			owner := func(id string) (user, reference sql.NullString) {
				t.Helper()
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "userId","referenceId" FROM "oauthClient" WHERE "clientId"=?`), id).Scan(&user, &reference))
				return
			}
			web := map[string]any{"redirect_uris": []string{"https://app.example.test/cb"}, "token_endpoint_auth_method": "none"}
			machine := map[string]any{"grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": "client_secret_post"}
			register := func(path, cookie, authorization string, body map[string]any) string {
				t.Helper()
				status, app := send(h, "POST", path, cookie, authorization, body)
				id, _ := app["client_id"].(string)
				if status != 201 || id == "" {
					t.Fatal("the registration failed", path, status, app)
				}
				return id
			}
			// Members' clients belong to the organization; an initial token's
			// reference owns the clients it registers.
			for _, path := range []string{"/oauth2/create-client", "/oauth2/register"} {
				id := register(path, cookie, "", web)
				if user, reference := owner(id); user.Valid || reference.String != "org-a" {
					t.Fatal("a member's client did not belong to the organization", path, user, reference)
				}
			}
			tokenClient := register("/oauth2/register", "", "Bearer org-token", web)
			if user, reference := owner(tokenClient); user.Valid || reference.String != "org-b" {
				t.Fatal("an initial token's client did not belong to its reference", user, reference)
			}
			// Clients with no owner.
			open := register("/oauth2/register", "", "", web)
			anonymous := register("/oauth2/register", "", "Bearer anon-token", machine)
			const document = "https://doc-owner.example.test/client.json"
			docs.set(document, `{"client_id":"`+document+`","redirect_uris":["http://127.0.0.1:41234/cb"]}`)
			q := url.Values{"client_id": {document}, "response_type": {"code"}, "redirect_uri": {"http://127.0.0.1:41234/cb"}, "scope": {"openid"}, "prompt": {"none"},
				"code_challenge": {strings.Repeat("c", 43)}, "code_challenge_method": {"S256"}}
			send(h, "GET", "/oauth2/authorize?"+q.Encode(), cookie, "", nil)
			for _, id := range []string{open, anonymous, document} {
				if user, reference := owner(id); user.Valid || reference.Valid {
					t.Fatal("a client that should have no owner has one", id, user, reference)
				}
			}
			// Without ClientReference, a reference-owned client has no owner.
			plain, plainOpts := host(false)
			refused := func(status int, err error) bool {
				var api *auth.APIError
				return status == 401 || errors.As(err, &api) && api.Status == 401
			}
			headers := http.Header{"Cookie": {cookie}}
			for _, tc := range []struct {
				h    *auth.Auth
				opts op.Options
				id   string
			}{{h, opts, open}, {h, opts, anonymous}, {h, opts, document}, {plain, plainOpts, tokenClient}} {
				req := httptest.NewRequest("GET", origin+"/api/auth/oauth2/get-clients", nil)
				req.Header.Set("Cookie", cookie)
				out := httptest.NewRecorder()
				tc.h.ServeHTTP(out, req)
				var listed []struct {
					ClientID string `json:"client_id"`
				}
				if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &listed) != nil || len(listed) == 0 && tc.h == h {
					t.Fatal("the client list failed", out.Code, out.Body.String())
				}
				for _, c := range listed {
					if c.ClientID == tc.id {
						t.Fatal("an ownerless client was listed", tc.id)
					}
				}
				for _, call := range []struct {
					method, path string
					body         any
				}{
					{"GET", "/oauth2/get-client?client_id=" + url.QueryEscape(tc.id), nil},
					{"POST", "/oauth2/update-client", map[string]any{"client_id": tc.id, "update": map[string]any{"client_name": "Taken"}}},
					{"POST", "/oauth2/client/rotate-secret", map[string]any{"client_id": tc.id}},
					{"POST", "/oauth2/delete-client", map[string]any{"client_id": tc.id}},
				} {
					if status, body := send(tc.h, call.method, call.path, cookie, "", call.body); !refused(status, nil) {
						t.Fatal("an ownerless client was reachable", tc.id, call.path, status, body)
					}
				}
				manager, err := op.NewClientManager(tc.h, s, tc.opts)
				must(err)
				if _, err := manager.UpdateClient(ctx, headers, tc.id, op.ClientAdminUpdate{Disabled: new(true)}); !refused(0, err) {
					t.Fatal("an ownerless client was disabled", tc.id, err)
				}
			}
			// Machine scopes are the one change server code can make.
			manager, err := op.NewClientManager(h, s, opts)
			must(err)
			if scopes, err := manager.SetClientCredentialsScopes(ctx, headers, anonymous, []string{"reports"}); err != nil || len(scopes) != 1 {
				t.Fatal("machine scopes were not set on an ownerless client", scopes, err)
			}
		})
	}
}
