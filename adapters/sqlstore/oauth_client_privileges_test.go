package sqlstore

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// Every client management action reaches ClientPrivileges with its client
// ID, the signed-in user and session and the request headers, a denial of
// any action answers 401, an approval never bypasses ownership except to
// set another owner's machine scopes, an ownerless client is never listed
// or reachable by an owner call, and without ClientPrivileges every action
// but configuring machine scopes is allowed.
func TestOAuthClientPrivileges(t *testing.T) {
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
			var mu sync.Mutex
			var seen []string
			var deny, caller string
			opts := op.Options{Scopes: []string{"openid", "reports"}, ClientPrivileges: func(_ context.Context, a op.ClientAccess) (bool, error) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, a.Action+" "+a.ClientID)
				caller = a.User.ID + " " + a.Session.ID + " " + a.Headers.Get("X-Trace")
				return a.Action != deny, nil
			}}
			p, err := op.New(opts)
			must(err)
			const origin = "https://privileges.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("v", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			var ownerUser string
			account := func(email string) (*client.Client, http.Header) {
				t.Helper()
				c, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
				must(err)
				signed, err := c.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: email, Password: "local privilege test password"})
				must(err)
				ownerUser = signed.User.ID
				return c, http.Header{"Cookie": {h.SessionCookie(*signed.Token, true).String()}}
			}
			owner, headers := account("owner@privileges.test")
			var ownerSession string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "id" FROM "session" WHERE "userId"=?`), ownerUser).Scan(&ownerSession))
			owned := ownerUser
			other, _ := account("other@privileges.test")
			manager, err := op.NewClientManager(h, s, opts)
			must(err)
			refused := func(err error) bool {
				var api *auth.APIError
				return errors.As(err, &api) && api.Status == 401
			}
			m := op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}}
			app, err := owner.CreateOAuthClient(ctx, m)
			must(err)
			_, err = owner.OAuthClient(ctx, app.ClientID)
			must(err)
			_, err = owner.OAuthClients(ctx)
			must(err)
			_, err = owner.RotateOAuthClientSecret(ctx, app.ClientID)
			must(err)
			traced := headers.Clone()
			traced.Set("X-Trace", "trace-1")
			_, err = manager.UpdateClient(ctx, traced, app.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"client_name": "Named"}})
			must(err)
			mu.Lock()
			if caller != owned+" "+ownerSession+" trace-1" {
				t.Fatal("the privilege callback did not get the user, session and headers", caller)
			}
			mu.Unlock()
			machine, err := manager.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}}, ClientCredentialsScopes: []string{"reports"}})
			must(err)
			must(owner.DeleteOAuthClient(ctx, machine.ClientID))
			want := []string{"create ", "read " + app.ClientID, "list ", "rotate " + app.ClientID, "update " + app.ClientID, "create ", "configure-client-credentials-scopes ", "delete " + machine.ClientID}
			mu.Lock()
			got := slices.Clone(seen)
			mu.Unlock()
			if !slices.Equal(got, want) {
				t.Fatal("the privilege callback did not see every action and client", got)
			}
			// A denied action answers 401.
			confidential, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_basic"})
			must(err)
			for _, action := range []string{"create", "read", "list", "update", "rotate", "configure-client-credentials-scopes", "delete"} {
				deny = action
				var err error
				switch action {
				case "create":
					_, err = owner.CreateOAuthClient(ctx, m)
				case "read":
					_, err = owner.OAuthClient(ctx, app.ClientID)
				case "list":
					_, err = owner.OAuthClients(ctx)
				case "update":
					_, err = manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"client_name": "Denied"}})
				case "rotate":
					_, err = owner.RotateOAuthClientSecret(ctx, app.ClientID)
				case "configure-client-credentials-scopes":
					_, err = manager.SetClientCredentialsScopes(ctx, headers, confidential.ClientID, []string{"reports"})
				case "delete":
					err = owner.DeleteOAuthClient(ctx, app.ClientID)
				}
				if !refused(err) {
					t.Fatal("a denied action was not refused", action, err)
				}
			}
			deny = ""
			mu.Lock()
			configured := slices.Contains(seen, "configure-client-credentials-scopes "+confidential.ClientID)
			mu.Unlock()
			if !configured {
				t.Fatal("the callback did not get the client whose machine scopes were set")
			}
			// Without ClientPrivileges every action is allowed except setting
			// machine scopes.
			plain := opts
			plain.ClientPrivileges = nil
			unguarded, err := op.NewClientManager(h, s, plain)
			must(err)
			created, err := unguarded.CreateClient(ctx, headers, op.ClientCreation{RegistrationMetadata: m})
			must(err)
			if _, err := unguarded.UpdateClient(ctx, headers, created.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"client_name": "Unguarded"}}); err != nil {
				t.Fatal("an update without ClientPrivileges was refused", err)
			}
			if _, err := unguarded.SetClientCredentialsScopes(ctx, headers, confidential.ClientID, []string{"reports"}); !refused(err) {
				t.Fatal("machine scopes were set without ClientPrivileges", err)
			}
			// A server without the callback also lets the owner read, list,
			// rotate and delete.
			openPlugin, err := op.New(plain)
			must(err)
			openHost, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("v", 40), Store: s, EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, Plugins: []auth.Plugin{openPlugin}, RateLimit: &off})
			must(err)
			openOwner, err := client.New(origin, &http.Client{Transport: guestTransport{openHost}})
			must(err)
			_, err = openOwner.SignInEmail(ctx, client.SignInRequest{Email: "owner@privileges.test", Password: "local privilege test password"})
			must(err)
			if _, err := openOwner.OAuthClient(ctx, created.ClientID); err != nil {
				t.Fatal("a read without ClientPrivileges was refused", err)
			}
			if list, err := openOwner.OAuthClients(ctx); err != nil || !slices.ContainsFunc(list, func(c op.ClientDetails) bool { return c.ClientID == created.ClientID }) {
				t.Fatal("a listing without ClientPrivileges was refused", err)
			}
			if _, err := openOwner.RotateOAuthClientSecret(ctx, created.ClientID); err != nil {
				t.Fatal("a rotation without ClientPrivileges was refused", err)
			}
			if err := openOwner.DeleteOAuthClient(ctx, created.ClientID); err != nil {
				t.Fatal("a deletion without ClientPrivileges was refused", err)
			}
			// Another owner's machine scopes may be set when update and
			// configure-client-credentials-scopes are both approved; any other
			// change to that client is refused.
			foreign, err := other.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_basic"})
			must(err)
			for _, action := range []string{"update", "configure-client-credentials-scopes"} {
				deny = action
				if _, err := manager.SetClientCredentialsScopes(ctx, headers, foreign.ClientID, []string{"reports"}); !refused(err) {
					t.Fatal("another owner's machine scopes were set with an action denied", action, err)
				}
			}
			deny = ""
			if scopes, err := manager.SetClientCredentialsScopes(ctx, headers, foreign.ClientID, []string{"reports"}); err != nil || !slices.Equal(scopes, []string{"reports"}) {
				t.Fatal("approved machine scopes were not set on another owner's client", scopes, err)
			}
			if _, err := manager.UpdateClient(ctx, headers, foreign.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"client_name": "Taken"}}); !refused(err) {
				t.Fatal("another owner's client was renamed", err)
			}
			// Approval does not make another user an owner.
			if _, err := other.OAuthClient(ctx, app.ClientID); !refused(err) {
				t.Fatal("an approved stranger read the client", err)
			}
			if err := other.DeleteOAuthClient(ctx, app.ClientID); !refused(err) {
				t.Fatal("an approved stranger deleted the client", err)
			}
			// An ownerless client is never listed or reachable by owners.
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "userId"=NULL WHERE "clientId"=?`), app.ClientID)
			must(err)
			listed := func() bool {
				t.Helper()
				list, err := owner.OAuthClients(ctx)
				must(err)
				return slices.ContainsFunc(list, func(c op.ClientDetails) bool { return c.ClientID == app.ClientID })
			}
			if listed() {
				t.Fatal("an ownerless client was listed")
			}
			if _, err := owner.OAuthClient(ctx, app.ClientID); !refused(err) {
				t.Fatal("an ownerless client was read", err)
			}
			if _, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Fields: map[string]any{"client_name": "X"}}); !refused(err) {
				t.Fatal("an ownerless client was updated", err)
			}
			// Without ClientReference a client owned by a reference has no
			// owner either: it is not listed, read or updated.
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "referenceId"=? WHERE "clientId"=?`), "team", app.ClientID)
			must(err)
			if listed() {
				t.Fatal("a reference-owned client was listed without ClientReference")
			}
			if _, err := owner.OAuthClient(ctx, app.ClientID); !refused(err) {
				t.Fatal("a reference-owned client was read without ClientReference", err)
			}
			if _, err := manager.UpdateClient(ctx, headers, app.ClientID, op.ClientAdminUpdate{Disabled: new(true)}); !refused(err) {
				t.Fatal("a reference-owned client was disabled without ClientReference", err)
			}
			// Machine scopes are the one change allowed on an ownerless
			// client, when update and configure-client-credentials-scopes are
			// both approved.
			worker, err := owner.CreateOAuthClient(ctx, op.RegistrationMetadata{GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_basic"})
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "userId"=NULL WHERE "clientId"=?`), worker.ClientID)
			must(err)
			deny = ""
			if scopes, err := manager.SetClientCredentialsScopes(ctx, headers, worker.ClientID, []string{"reports"}); err != nil || !slices.Equal(scopes, []string{"reports"}) {
				t.Fatal("approved machine scopes were not set on an ownerless client", scopes, err)
			}
		})
	}
}
