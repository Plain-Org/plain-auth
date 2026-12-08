package sqlstore

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// Encrypted secret storage seals each secret for its client: the row holds
// an envelope rather than a digest, the secret authenticates, a wrong one,
// an envelope copied to another client or a damaged envelope fails like a
// wrong secret, and rotation seals the new secret. A host's own encrypt and
// decrypt pair works the same way, its decrypt error is a server error, and
// the secret it returns keys the client's HS256 ID tokens.
func TestEncryptedClientSecrets(t *testing.T) {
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
			const origin = "https://secrets.example.test"
			off := false
			host := func(r op.RegistrationOptions) (*auth.Auth, *client.Client) {
				t.Helper()
				r.Enabled = true
				p, err := op.New(op.Options{Scopes: []string{"openid", "reports"}, DisableJWTPlugin: true, Registration: r})
				must(err)
				h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("e", 40), Store: s, EmailAndPassword: true, Plugins: []auth.Plugin{p}, RateLimit: &off})
				must(err)
				c, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
				must(err)
				return h, c
			}
			stored := func(id string) string {
				t.Helper()
				var v string
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientSecret" FROM "oauthClient" WHERE "clientId"=?`), id).Scan(&v))
				return v
			}
			// Revocation authenticates the client first and answers 200 for
			// an unknown token.
			revoke := func(h *auth.Auth, id, secret string) (int, string) {
				t.Helper()
				form := url.Values{"client_id": {id}, "client_secret": {secret}, "token": {"unknown-token"}}
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/revoke", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body struct {
					Error string `json:"error"`
				}
				_ = json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body.Error
			}
			authenticates := func(h *auth.Auth, id, secret string) bool {
				t.Helper()
				status, _ := revoke(h, id, secret)
				return status == 200
			}
			// A secret that does not match is refused as a client error.
			unauthenticated := func(h *auth.Auth, id, secret string) bool {
				t.Helper()
				status, code := revoke(h, id, secret)
				return (status == 400 || status == 401) && code == "invalid_client"
			}
			m := op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, TokenEndpointAuthMethod: "client_secret_post"}
			h, owner := host(op.RegistrationOptions{SecretStorage: "encrypted"})
			account, err := owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@secrets.test", Password: "local secret test password"})
			must(err)
			first, err := owner.RegisterOAuthClient(ctx, m)
			must(err)
			second, err := owner.RegisterOAuthClient(ctx, m)
			must(err)
			envelope := stored(first.ClientID)
			if !strings.HasPrefix(envelope, "authn.v1.") || strings.Contains(envelope, first.ClientSecret) {
				t.Fatal("the stored secret is not an envelope", envelope)
			}
			if !authenticates(h, first.ClientID, first.ClientSecret) || !unauthenticated(h, first.ClientID, first.ClientSecret+"x") {
				t.Fatal("the encrypted secret did not authenticate exactly")
			}
			// Only the auth secret that sealed the envelope opens it.
			resealing, err := op.New(op.Options{Scopes: []string{"openid", "reports"}, DisableJWTPlugin: true, Registration: op.RegistrationOptions{Enabled: true, SecretStorage: "encrypted"}})
			must(err)
			rekeyed, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("f", 40), Store: s, EmailAndPassword: true, Plugins: []auth.Plugin{resealing}, RateLimit: &off})
			must(err)
			if !unauthenticated(rekeyed, first.ClientID, first.ClientSecret) {
				t.Fatal("an envelope opened under another auth secret")
			}
			own := stored(second.ClientID)
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "clientSecret"=? WHERE "clientId"=?`), envelope, second.ClientID)
			must(err)
			if !unauthenticated(h, second.ClientID, first.ClientSecret) {
				t.Fatal("an envelope copied to another client was not refused as a wrong secret")
			}
			// One changed character in the client's own envelope.
			damaged := []byte(own)
			i := len("authn.v1.") + (len(own)-len("authn.v1."))/2
			if damaged[i] == 'A' {
				damaged[i] = 'B'
			} else {
				damaged[i] = 'A'
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "clientSecret"=? WHERE "clientId"=?`), string(damaged), second.ClientID)
			must(err)
			if !unauthenticated(h, second.ClientID, second.ClientSecret) {
				t.Fatal("a damaged envelope was not refused as a wrong secret")
			}
			rotated, err := owner.RotateOAuthClientSecret(ctx, first.ClientID)
			must(err)
			if after := stored(first.ClientID); after == envelope || !strings.HasPrefix(after, "authn.v1.") || !authenticates(h, first.ClientID, rotated.ClientSecret) || authenticates(h, first.ClientID, first.ClientSecret) {
				t.Fatal("rotation did not seal the new secret", after)
			}
			// A host encrypt and decrypt pair is used the same way, and its
			// decrypt error is the server's.
			var decrypted string
			custom, customOwner := host(op.RegistrationOptions{
				StoreSecret: func(_ context.Context, raw string) (string, error) { return "sealed:" + reverse(raw), nil },
				DecryptSecret: func(_ context.Context, v string) (string, error) {
					if v == "sealed:broken" {
						return "", errors.New("the host's key is unavailable")
					}
					decrypted = reverse(strings.TrimPrefix(v, "sealed:"))
					return decrypted, nil
				},
			})
			_, err = customOwner.SignInEmail(ctx, client.SignInRequest{Email: "owner@secrets.test", Password: "local secret test password"})
			must(err)
			m.Scope = "openid reports"
			app, err := customOwner.RegisterOAuthClient(ctx, m)
			must(err)
			if stored(app.ClientID) != "sealed:"+reverse(app.ClientSecret) || !authenticates(custom, app.ClientID, app.ClientSecret) || !unauthenticated(custom, app.ClientID, "wrong") {
				t.Fatal("the host's encrypt and decrypt pair was not used")
			}
			// The decrypted secret keys the client's HS256 ID token.
			var sid string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "id" FROM "session" WHERE "userId"=? ORDER BY "createdAt" DESC`), account.User.ID).Scan(&sid))
			verifier := strings.Repeat("v", 64)
			challenge := sha256.Sum256([]byte(verifier))
			raw := rand.Text()
			digest := sha256.Sum256([]byte(raw))
			now := time.Now().UTC()
			value, err := json.Marshal(map[string]any{"type": "authorization_code", "userId": account.User.ID, "sessionId": sid, "authTime": now.UnixMilli(),
				"query": map[string]any{"client_id": app.ClientID, "scope": "openid reports", "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:])}})
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`),
				rand.Text(), base64.RawURLEncoding.EncodeToString(digest[:]), string(value), s.date(now), s.date(now), s.date(now.Add(time.Minute)))
			must(err)
			// The client may end sessions, so its ID token is a logout hint.
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "enableEndSession"=? WHERE "clientId"=?`), true, app.ClientID)
			must(err)
			decrypted = ""
			form := url.Values{"grant_type": {"authorization_code"}, "client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "code": {raw}, "code_verifier": {verifier}}
			req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			custom.ServeHTTP(out, req)
			var tokens struct {
				IDToken string `json:"id_token"`
			}
			must(json.Unmarshal(out.Body.Bytes(), &tokens))
			parts := strings.Split(tokens.IDToken, ".")
			if out.Code != 200 || len(parts) != 3 || decrypted != app.ClientSecret {
				t.Fatal("the exchange did not read the secret back through the host", out.Code, out.Body.String())
			}
			mac := hmac.New(sha256.New, []byte(decrypted))
			mac.Write([]byte(parts[0] + "." + parts[1]))
			if header, _ := base64.RawURLEncoding.DecodeString(parts[0]); string(header) != `{"alg":"HS256"}` || base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) != parts[2] {
				t.Fatal("the ID token was not signed with the decrypted secret", string(header))
			}
			// The hint is checked with the stored secret read back through
			// the host.
			decrypted = ""
			req = httptest.NewRequest("POST", origin+"/api/auth/oauth2/end-session", strings.NewReader(`{"id_token_hint":"`+tokens.IDToken+`"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Origin", origin)
			out = httptest.NewRecorder()
			custom.ServeHTTP(out, req)
			if out.Code != 200 || decrypted != app.ClientSecret {
				t.Fatal("the logout hint was not checked with the decrypted secret", out.Code, out.Body.String())
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "oauthClient" SET "clientSecret"=? WHERE "clientId"=?`), "sealed:broken", app.ClientID)
			must(err)
			if status, _ := revoke(custom, app.ClientID, app.ClientSecret); status != 500 {
				t.Fatal("the host's decrypt error was not a server error", status)
			}
		})
	}
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// Every secret storage mode: by default a hashed digest, the base64url
// SHA-256 of the secret without its prefix; a host StoreSecret replaces it
// and is recomputed to authenticate; a VerifySecret receives the unprefixed
// secret with the stored value; with DisableJWTPlugin the default is an
// envelope sealed with the auth secret, or a host's encrypt and decrypt
// pair. A secret without its configured prefix, or with extra characters,
// never authenticates, and an unknown mode is refused at startup.
func TestClientSecretStorageModes(t *testing.T) {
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
			const origin = "https://hashed.example.test"
			off := false
			mac := func(raw string) string {
				m := hmac.New(sha256.New, []byte("local test digest key"))
				m.Write([]byte(raw))
				return hex.EncodeToString(m.Sum(nil))
			}
			var verified [][2]string
			m := op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/cb"}, TokenEndpointAuthMethod: "client_secret_post"}
			is := func(want func(raw string) string) func(raw, stored string) bool {
				return func(raw, stored string) bool { return stored == want(raw) }
			}
			if _, err := op.New(op.Options{Registration: op.RegistrationOptions{Enabled: true, SecretStorage: "plain"}}); err == nil || !strings.Contains(err.Error(), `unknown client secret storage "plain"`) {
				t.Fatal("an unknown secret storage mode was accepted", err)
			}
			for i, tc := range []struct {
				name     string
				noJWT    bool
				opts     op.RegistrationOptions
				expected func(raw, stored string) bool
			}{
				{"default", false, op.RegistrationOptions{}, is(func(raw string) string {
					sum := sha256.Sum256([]byte(raw))
					return base64.RawURLEncoding.EncodeToString(sum[:])
				})},
				{"store", false, op.RegistrationOptions{StoreSecret: func(_ context.Context, raw string) (string, error) { return mac(raw), nil }}, is(mac)},
				{"verify", false, op.RegistrationOptions{
					StoreSecret: func(_ context.Context, raw string) (string, error) { return "salted$" + mac(raw), nil },
					VerifySecret: func(_ context.Context, raw, stored string) (bool, error) {
						verified = append(verified, [2]string{raw, stored})
						return stored == "salted$"+mac(raw), nil
					}}, is(func(raw string) string { return "salted$" + mac(raw) })},
				{"encrypted", true, op.RegistrationOptions{}, func(raw, stored string) bool {
					return strings.HasPrefix(stored, "authn.v1.") && !strings.Contains(stored, raw)
				}},
				{"sealed", true, op.RegistrationOptions{
					StoreSecret: func(_ context.Context, raw string) (string, error) { return "sealed:" + reverse(raw), nil },
					DecryptSecret: func(_ context.Context, v string) (string, error) {
						return reverse(strings.TrimPrefix(v, "sealed:")), nil
					},
				}, is(func(raw string) string { return "sealed:" + reverse(raw) })},
			} {
				r := tc.opts
				r.Enabled, r.SecretPrefix = true, "cs_"
				p, err := op.New(op.Options{Scopes: []string{"reports"}, DisableJWTPlugin: tc.noJWT, Registration: r})
				must(err)
				plugins := []auth.Plugin{p}
				if !tc.noJWT {
					signing, err := auth.NewJWT(auth.JWTOptions{})
					must(err)
					plugins = append(plugins, signing)
				}
				h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("h", 40), Store: s, EmailAndPassword: true, Plugins: plugins, RateLimit: &off})
				must(err)
				c, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
				must(err)
				email := tc.name + "@hashed.test"
				_, err = c.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: email, Password: "local hashed test password"})
				must(err)
				app, err := c.RegisterOAuthClient(ctx, m)
				must(err)
				var stored string
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientSecret" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&stored))
				raw, prefixed := strings.CutPrefix(app.ClientSecret, "cs_")
				if !prefixed || raw == "" || stored == app.ClientSecret || !tc.expected(raw, stored) {
					t.Fatal("the stored secret is not the expected digest", i, tc.name, stored)
				}
				authenticates := func(secret string) bool {
					form := url.Values{"client_id": {app.ClientID}, "client_secret": {secret}, "token": {"unknown-token"}}
					req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/revoke", strings.NewReader(form.Encode()))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					out := httptest.NewRecorder()
					h.ServeHTTP(out, req)
					return out.Code == 200
				}
				verified = nil
				if !authenticates(app.ClientSecret) || authenticates(app.ClientSecret+"x") || authenticates(raw) {
					t.Fatal("a hashed secret did not authenticate exactly", tc.name)
				}
				if tc.name == "verify" && (len(verified) != 2 || verified[0] != [2]string{raw, stored} || verified[1] != [2]string{raw + "x", stored}) {
					t.Fatal("VerifySecret did not receive the unprefixed secret and the stored value", verified)
				}
			}
		})
	}
}
