package sqlstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
	jose "github.com/go-jose/go-jose/v4"
)

// An operator-managed client refuses deletion, secret rotation, key
// rotation, an owner's or an administrator's update and a scope update with
// 400 invalid_client and the description that trusted clients must be
// updated manually, as another runtime refuses a trusted client, and stays
// as it was, while the owner's other clients still update.
func TestOAuthImmutableClients(t *testing.T) {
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
			defer s.Close()
			opts := op.Options{ImmutableClientIDs: []string{"operator", "signer"}, Registration: op.RegistrationOptions{Enabled: true}, Assertions: op.AssertionOptions{AllowKeyRotation: true}}
			p, err := op.New(opts)
			must(err)
			const origin = "https://immutable.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("k", 40), Store: s, EmailAndPassword: true, Plugins: []auth.Plugin{p}, RateLimit: &off})
			must(err)
			owner, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
			must(err)
			account, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@immutable.test", Password: "safe local test password"})
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "oauthClient" ("id","clientId","redirectUris","clientSecret","userId","tokenEndpointAuthMethod","clientCredentialsScopes") VALUES (?,?,?,?,?,?,?)`),
				"operator-row", "operator", "[]", "stored-digest", account.User.ID, "client_secret_post", `["reports"]`)
			must(err)
			// The signer authenticates with an inline key set.
			public, private, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			keySet := func(key any, kid string) json.RawMessage {
				raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, Use: "sig", KeyID: kid, Algorithm: "EdDSA"}}})
				must(err)
				return raw
			}
			stored := string(keySet(public, "current"))
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "oauthClient" ("id","clientId","name","redirectUris","userId","tokenEndpointAuthMethod","jwks") VALUES (?,?,?,?,?,?,?)`),
				"signer-row", "signer", "Signer", "[]", account.User.ID, "private_key_jwt", stored)
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "oauthClient" ("id","clientId","name","redirectUris","userId","tokenEndpointAuthMethod") VALUES (?,?,?,?,?,?)`),
				"ordinary-row", "ordinary", "Ordinary", `["https://ordinary.example.test/callback"]`, account.User.ID, "client_secret_post")
			must(err)
			const manually = "trusted clients must be updated manually"
			refused := func(what string, err error) {
				t.Helper()
				var api *auth.APIError
				var oauth *auth.OAuthError
				if !(errors.As(err, &api) && api.Status == 400 && api.Code == "invalid_client" && api.Message == manually ||
					errors.As(err, &oauth) && oauth.Status == 400 && oauth.Code == "invalid_client" && oauth.Description == manually) {
					t.Fatal("an operator-managed client was not refused with invalid_client", what, err)
				}
			}
			refused("deletion", owner.DeleteOAuthClient(ctx, "operator"))
			_, err = owner.RotateOAuthClientSecret(ctx, "operator")
			refused("secret rotation", err)
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", "current"))
			must(err)
			claims, err := json.Marshal(map[string]any{"iss": "signer", "sub": "signer", "aud": origin + "/api/auth/oauth2/client/rotate-keys", "jti": rand.Text(), "exp": time.Now().Unix() + 90})
			must(err)
			signed, err := signer.Sign(claims)
			must(err)
			assertion, err := signed.CompactSerialize()
			must(err)
			next, _, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			_, err = owner.RotateOAuthClientKeys(ctx, assertion, keySet(next, "next"))
			refused("key rotation", err)
			// The owner's update of the trusted client is refused; of another
			// client it applies.
			update := func(id string) (int, map[string]any) {
				t.Helper()
				body, err := json.Marshal(map[string]any{"client_id": id, "update": map[string]any{"client_name": "Renamed"}})
				must(err)
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/update-client", strings.NewReader(string(body)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", origin)
				req.AddCookie(h.SessionCookie(*account.Token, true))
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var answer map[string]any
				must(json.Unmarshal(out.Body.Bytes(), &answer))
				return out.Code, answer
			}
			for _, id := range []string{"operator", "signer"} {
				if status, answer := update(id); status != 400 || answer["error"] != "invalid_client" || answer["error_description"] != manually {
					t.Fatal("an owner's update of a trusted client was not refused", id, status, answer)
				}
			}
			if status, answer := update("ordinary"); status != 200 || answer["client_name"] != "Renamed" {
				t.Fatal("an owner's update of an ordinary client was refused", status, answer)
			}
			manager, err := op.NewClientManager(h, s, opts)
			must(err)
			headers := http.Header{}
			headers.Add("Cookie", h.SessionCookie(*account.Token, true).String())
			// Clearing the grant needs no approval, so only the immutability
			// check can refuse it.
			_, err = manager.SetClientCredentialsScopes(ctx, headers, "operator", []string{})
			refused("scope update", err)
			_, err = manager.UpdateClient(ctx, headers, "operator", op.ClientAdminUpdate{Fields: map[string]any{"client_name": "Renamed"}})
			refused("administrative update", err)
			var secret, machineScopes string
			var name *string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientSecret","clientCredentialsScopes","name" FROM "oauthClient" WHERE "clientId"=?`), "operator").Scan(&secret, &machineScopes, &name))
			if secret != "stored-digest" || machineScopes != `["reports"]` || name != nil {
				t.Fatal("a refused change altered the operator-managed client", secret, machineScopes, name)
			}
			var keys, signerName string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "jwks","name" FROM "oauthClient" WHERE "clientId"=?`), "signer").Scan(&keys, &signerName))
			if !sameJSON(keys, stored) || signerName != "Signer" {
				t.Fatal("a refused change altered the signing client", keys, signerName)
			}
			var ordinary string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "name" FROM "oauthClient" WHERE "clientId"=?`), "ordinary").Scan(&ordinary))
			if ordinary != "Renamed" {
				t.Fatal("the ordinary client's update was not stored", ordinary)
			}
		})
	}
}
