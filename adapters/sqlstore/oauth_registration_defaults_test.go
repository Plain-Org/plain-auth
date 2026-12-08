package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	"github.com/Plain-Org/plain-auth/plugins/bearer"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// Without scope options a registration takes the issuer's scopes, and
// without generators its client ID and secret are 32 ASCII letters. An
// initial access token whose authorization names nobody registers a client
// without an owner, one naming a reference attaches only that reference,
// and configured generators serve registration and rotation.
func TestDefaultOAuthRegistration(t *testing.T) {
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
			const origin = "https://defaults.example.test"
			off := false
			host := func(r op.RegistrationOptions) *auth.Auth {
				p, err := op.New(op.Options{Scopes: []string{"openid", "reports"}, Registration: r})
				must(err)
				h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("k", 40), Store: s, EmailAndPassword: true, Plugins: []auth.Plugin{p}, RateLimit: &off})
				must(err)
				return h
			}
			sdk := func(h *auth.Auth) *client.Client {
				c, err := client.New(origin, &http.Client{Transport: guestTransport{h}})
				must(err)
				return c
			}
			anonymous := func(_ context.Context, token string, _ http.Header, _ op.RegistrationMetadata) (*op.InitialAuthorization, error) {
				if token == "tenant-token" {
					return &op.InitialAuthorization{ReferenceID: "tenant"}, nil
				}
				return &op.InitialAuthorization{}, nil
			}
			plain := host(op.RegistrationOptions{Enabled: true, ValidateInitialToken: anonymous})
			owner := sdk(plain)
			_, err = owner.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@defaults.test", Password: "safe local test password"})
			must(err)
			m := op.RegistrationMetadata{RedirectURIs: []string{"https://app.example.test/callback"}}
			app, err := owner.RegisterOAuthClient(ctx, m)
			must(err)
			letters := regexp.MustCompile(`^[A-Za-z]{32}$`)
			var stored []byte
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "scopes" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&stored))
			var scopes []string
			must(json.Unmarshal(stored, &scopes))
			if !letters.MatchString(app.ClientID) || !letters.MatchString(app.ClientSecret) || app.Scope != "openid reports" || !slices.Equal(scopes, []string{"openid", "reports"}) {
				t.Fatal("a default registration did not take the issuer's scopes and 32-letter credentials", app.ClientID, app.Scope, scopes)
			}
			if app.SecretExpiresAt == nil || *app.SecretExpiresAt != 0 {
				t.Fatal("a default secret did not report that it never expires", app.SecretExpiresAt)
			}
			public, err := owner.RegisterOAuthClient(ctx, op.RegistrationMetadata{RedirectURIs: m.RedirectURIs, TokenEndpointAuthMethod: "none"})
			if err != nil || public.ClientSecret != "" || public.SecretExpiresAt != nil {
				t.Fatal("a public registration reported a secret expiry", public.SecretExpiresAt, err)
			}
			bearer, err := sdk(plain).WithBearerToken("anyone")
			must(err)
			ownerless, err := bearer.RegisterOAuthClient(ctx, m)
			must(err)
			if ownerless.UserID != "" || ownerless.ReferenceID != "" {
				t.Fatal("an initial access token naming nobody registered an owned client", ownerless.UserID, ownerless.ReferenceID)
			}
			tenantBearer, err := sdk(plain).WithBearerToken("tenant-token")
			must(err)
			tenant, err := tenantBearer.RegisterOAuthClient(ctx, m)
			must(err)
			var storedUser, storedReference *string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "userId","referenceId" FROM "oauthClient" WHERE "clientId"=?`), tenant.ClientID).Scan(&storedUser, &storedReference))
			if tenant.UserID != "" || tenant.ReferenceID != "tenant" || storedUser != nil || storedReference == nil || *storedReference != "tenant" {
				t.Fatal("an initial access token's reference was not attached to the client alone", tenant.UserID, tenant.ReferenceID, storedUser, storedReference)
			}
			generated := host(op.RegistrationOptions{Enabled: true, GenerateClientID: func() (string, error) { return "configured-client-id", nil },
				GenerateClientSecret: func() (string, error) { return "rotated-by-generator", nil }, SecretLifetime: 30 * 24 * time.Hour})
			rotator := sdk(generated)
			_, err = rotator.SignInEmail(ctx, client.SignInRequest{Email: "owner@defaults.test", Password: "safe local test password"})
			must(err)
			configured, err := rotator.RegisterOAuthClient(ctx, m)
			if err != nil || configured.ClientID != "configured-client-id" || configured.ClientSecret != "rotated-by-generator" {
				t.Fatal("registration did not use the configured ID and secret generators", configured.ClientID, configured.ClientSecret, err)
			}
			// The configured secret lifetime is reported from the issue time;
			// it is informational, so the stored client keeps no expiry.
			if configured.SecretExpiresAt == nil || *configured.SecretExpiresAt != configured.IssuedAt+30*24*3600 {
				t.Fatal("the configured secret lifetime was not reported", configured.IssuedAt, configured.SecretExpiresAt)
			}
			rotated, err := rotator.RotateOAuthClientSecret(ctx, app.ClientID)
			if err != nil || rotated.ClientSecret != "rotated-by-generator" {
				t.Fatal("rotation did not use the configured secret generator", rotated.ClientSecret, err)
			}
		})
	}
}

// A Bearer credential without ValidateInitialToken is refused with 401
// invalid_token even when open registration is on, and with the bearer
// plugin a session token counts as that session, so its user owns the
// client and the initial token callback is never asked.
func TestRegistrationBearerCredentials(t *testing.T) {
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
			const origin = "https://bearer-registration.example.test"
			off := false
			host := func(r op.RegistrationOptions, extra ...auth.Plugin) *auth.Auth {
				p, err := op.New(op.Options{Scopes: []string{"openid", "reports"}, Registration: r})
				must(err)
				h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("k", 40), Store: s, EmailAndPassword: true, Plugins: append([]auth.Plugin{p}, extra...), RateLimit: &off})
				must(err)
				return h
			}
			register := func(h *auth.Auth, authorization string) *httptest.ResponseRecorder {
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/register", strings.NewReader(`{"redirect_uris":["https://app.example.test/cb"],"token_endpoint_auth_method":"none"}`))
				req.Header.Set("Content-Type", "application/json")
				if authorization != "" {
					req.Header.Set("Authorization", authorization)
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				return out
			}
			count := func() int {
				var n int
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "oauthClient"`)).Scan(&n))
				return n
			}
			open := host(op.RegistrationOptions{Enabled: true, AllowUnauthenticated: true})
			out := register(open, "Bearer anything")
			var refusal map[string]string
			if out.Code != 401 || json.Unmarshal(out.Body.Bytes(), &refusal) != nil || refusal["error"] != "invalid_token" || refusal["error_description"] != "Invalid initial access token" ||
				out.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` || !strings.Contains(out.Header().Get("Access-Control-Expose-Headers"), "WWW-Authenticate") || count() != 0 {
				t.Fatal("a Bearer token fell through to open registration", out.Code, out.Body.String(), out.Header(), count())
			}
			if out := register(open, ""); out.Code != 201 || count() != 1 {
				t.Fatal("open registration was off", out.Code, out.Body.String())
			}
			called := false
			withBearer := host(op.RegistrationOptions{Enabled: true, ValidateInitialToken: func(context.Context, string, http.Header, op.RegistrationMetadata) (*op.InitialAuthorization, error) {
				called = true
				return &op.InitialAuthorization{ReferenceID: "wrong"}, nil
			}}, bearer.New(bearer.Options{}))
			c, err := client.New(origin, &http.Client{Transport: guestTransport{withBearer}})
			must(err)
			signed, err := c.SignUpEmail(ctx, client.SignUpRequest{Name: "Owner", Email: "owner@bearer-registration.test", Password: "safe local test password"})
			must(err)
			out = register(withBearer, "Bearer "+*signed.Token)
			var app struct {
				ClientID    string `json:"client_id"`
				UserID      string `json:"user_id"`
				ReferenceID string `json:"reference_id"`
			}
			must(json.Unmarshal(out.Body.Bytes(), &app))
			var userID, referenceID sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "userId","referenceId" FROM "oauthClient" WHERE "clientId"=?`), app.ClientID).Scan(&userID, &referenceID))
			if out.Code != 201 || app.UserID != signed.User.ID || app.ReferenceID != "" || called || userID.String != signed.User.ID || referenceID.Valid {
				t.Fatal("a bearer session token was not treated as the session", out.Code, out.Body.String(), called, userID, referenceID)
			}
			out = register(withBearer, "Bearer not-a-session")
			must(json.Unmarshal(out.Body.Bytes(), &app))
			if out.Code != 201 || app.ReferenceID != "wrong" || !called {
				t.Fatal("an unknown Bearer token did not reach the initial token callback", out.Code, out.Body.String(), called)
			}
		})
	}
}
