package sqlstore

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	plainauth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	ak "github.com/Plain-Org/plain-auth/plugins/apikey"
	"github.com/Plain-Org/plain-auth/schema"
)

// A key's permissions map resources to actions: verification needs every
// required resource and every required action; the server may replace the
// map, while the browser update route refuses it. A saved update and a
// successful verification stamp updatedAt, and a refused update does not.
func TestAPIKeyPermissionsAndUpdatedAt(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ddl, err := schema.Generate(dialect, []string{"api-key"})
			must(err)
			store, err := OpenWithSchema(ctx, dialect, organizationTestDSN(t, dialect), ddl)
			must(err)
			defer store.Close()
			keys, err := ak.New(ak.Options{Store: store})
			must(err)
			plugin, err := ak.NewPlugin(keys)
			must(err)
			const origin = "https://key-policy.example"
			host, err := plainauth.New(plainauth.Options{Store: store, BaseURL: origin, Secret: strings.Repeat("k", 32), EmailAndPassword: true, RateLimit: new(bool), Plugins: []plainauth.Plugin{plugin}})
			must(err)
			member, err := client.New(origin, &http.Client{Transport: guestTransport{host}})
			must(err)
			account, err := member.SignUpEmail(ctx, client.SignUpRequest{Name: "Policy", Email: "policy@example.test", Password: "policy-password"})
			must(err)
			uid := account.User.ID
			valid := func(secret string, required ak.Permissions) bool {
				t.Helper()
				v, err := keys.Verify(ctx, secret, required)
				must(err)
				if !v.Valid && (v.Error == nil || v.Error.Code != "KEY_NOT_FOUND") {
					t.Fatalf("a refused verification answered %+v", v.Error)
				}
				return v.Valid
			}
			stored := func(id string) ak.Permissions {
				t.Helper()
				var raw string
				must(store.db.QueryRowContext(ctx, store.bind(`SELECT "permissions" FROM "apikey" WHERE "id"=?`), id).Scan(&raw))
				var out ak.Permissions
				must(json.Unmarshal([]byte(raw), &out))
				return out
			}
			same := func(a, b ak.Permissions) bool {
				return maps.EqualFunc(a, b, func(x, y []string) bool { return slices.Equal(x, y) })
			}

			// Several resources with several actions each.
			grants := ak.Permissions{"files": {"read", "write", "delete"}, "users": {"read"}, "projects": {"read", "write"}}
			wide, err := keys.Create(ctx, uid, ak.CreateInput{Policy: ak.Policy{Permissions: grants}})
			must(err)
			if !valid(wide.Secret, ak.Permissions{"files": {"read", "delete"}, "projects": {"write"}}) {
				t.Fatal("a key with every required action was refused")
			}
			if valid(wide.Secret, ak.Permissions{"files": {"read"}, "users": {"write"}}) {
				t.Fatal("a key missing one required action was accepted")
			}
			if valid(wide.Secret, ak.Permissions{"billing": {"read"}}) {
				t.Fatal("a key without the required resource was accepted")
			}
			if got := stored(wide.ID); !same(got, grants) {
				t.Fatal("the stored permissions are", got)
			}
			if k, err := keys.Get(ctx, uid, wide.ID); err != nil || !same(k.Permissions, grants) {
				t.Fatal("Get returned other permissions:", err)
			}

			// The server replaces the map; the browser cannot.
			narrow, err := keys.Create(ctx, uid, ak.CreateInput{Policy: ak.Policy{Permissions: ak.Permissions{"files": {"read"}}}})
			must(err)
			replacement := ak.Permissions{"users": {"read", "write"}, "projects": {"delete"}}
			if valid(narrow.Secret, ak.Permissions{"users": {"write"}}) {
				t.Fatal("the narrow key already held the new grants")
			}
			updated, err := keys.Update(ctx, uid, narrow.ID, ak.UpdateInput{Policy: ak.Policy{Permissions: replacement}})
			must(err)
			if k, err := keys.Get(ctx, uid, narrow.ID); err != nil || !same(updated.Permissions, replacement) || !same(k.Permissions, replacement) || !same(stored(narrow.ID), replacement) {
				t.Fatal("the server update did not replace the permissions:", updated.Permissions, err)
			}
			if !valid(narrow.Secret, ak.Permissions{"users": {"write"}, "projects": {"delete"}}) {
				t.Fatal("the replaced permissions did not verify")
			}
			if valid(narrow.Secret, ak.Permissions{"files": {"read"}}) {
				t.Fatal("a grant missing from the new map survived the update")
			}
			err = member.Do(ctx, http.MethodPost, "/api-key/update", map[string]any{"keyId": narrow.ID, "permissions": map[string][]string{"admin": {"all"}}}, nil)
			var api *plainauth.APIError
			if !errors.As(err, &api) || api.Status != 400 || api.Code != "SERVER_ONLY_PROPERTY" || !same(stored(narrow.ID), replacement) {
				t.Fatal("the browser update of permissions answered", err)
			}

			// updatedAt moves on a saved update and a verification only.
			backdate := func() time.Time {
				t.Helper()
				then := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
				_, err := store.db.ExecContext(ctx, store.bind(`UPDATE "apikey" SET "updatedAt"=? WHERE "id"=?`), store.date(then), wide.ID)
				must(err)
				return then
			}
			stamp := func() time.Time {
				t.Helper()
				k, err := keys.Get(ctx, uid, wide.ID)
				must(err)
				return k.UpdatedAt
			}
			backdate()
			name := "renamed"
			renamed, err := keys.Update(ctx, uid, wide.ID, ak.UpdateInput{Name: &name})
			must(err)
			if time.Since(renamed.UpdatedAt) > time.Minute || time.Since(stamp()) > time.Minute || !stamp().After(renamed.CreatedAt.Add(-time.Second)) {
				t.Fatal("a saved update did not stamp updatedAt:", renamed.UpdatedAt, stamp())
			}
			backdate()
			valid(wide.Secret, nil)
			if time.Since(stamp()) > time.Minute {
				t.Fatal("a verification did not stamp updatedAt:", stamp())
			}
			then := backdate()
			short := time.Second
			_, err = keys.Update(ctx, uid, wide.ID, ak.UpdateInput{ExpiresIn: &short})
			if !errors.As(err, &api) || api.Code != "EXPIRES_IN_IS_TOO_SMALL" {
				t.Fatal("a too short expiry answered", err)
			}
			if got := stamp(); !got.Equal(then) {
				t.Fatal("a refused update moved updatedAt from", then, "to", got)
			}
		})
	}
}
