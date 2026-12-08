package sqlstore

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// A registered client's jwks_uri must be on an exact trusted origin, one
// configured or one the request's trusted origins add, as another runtime
// reads the request's trusted origins.
func TestRegisteredClientKeyOrigins(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			s, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"oauth-provider", "jwt"}, schema.Options{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			p, err := op.New(op.Options{Registration: op.RegistrationOptions{Enabled: true, AllowUnauthenticated: true}})
			if err != nil {
				t.Fatal(err)
			}
			signing, err := auth.NewJWT(auth.JWTOptions{})
			if err != nil {
				t.Fatal(err)
			}
			const origin = "https://issuer.example.test"
			h, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("k", 40), Store: s, Plugins: []auth.Plugin{p, signing}, RateLimit: new(bool),
				TrustedOrigins: []string{"https://static-keys.example.test", "https://*.wild-keys.example.test"},
				TrustedOriginsForRequest: func(r *http.Request) ([]string, error) {
					if r.Header.Get("X-Tenant") == "a" {
						return []string{"https://tenant-keys.example.test"}, nil
					}
					return nil, nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			register := func(jwksURI, tenant string) *httptest.ResponseRecorder {
				body, _ := json.Marshal(map[string]any{"redirect_uris": []string{"https://app.example.test/cb"}, "token_endpoint_auth_method": "private_key_jwt", "jwks_uri": jwksURI})
				req := httptest.NewRequest("POST", origin+"/api/auth/oauth2/register", bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				if tenant != "" {
					req.Header.Set("X-Tenant", tenant)
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				return out
			}
			refused := func(out *httptest.ResponseRecorder) bool {
				return out.Code == 400 && strings.Contains(out.Body.String(), "jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin")
			}
			if out := register("https://static-keys.example.test/jwks", ""); out.Code != 201 {
				t.Fatal("a key set on a configured origin was refused", out.Code, out.Body.String())
			}
			if out := register("https://tenant-keys.example.test/jwks", "a"); out.Code != 201 {
				t.Fatal("a key set on an origin the request trusts was refused", out.Code, out.Body.String())
			}
			if out := register("https://tenant-keys.example.test/jwks", ""); !refused(out) {
				t.Fatal("a key set on another request's origin was accepted", out.Code, out.Body.String())
			}
			// A wildcard entry does not count, where another runtime honours it.
			if out := register("https://keys.wild-keys.example.test/jwks", ""); !refused(out) {
				t.Fatal("a wildcard trusted origin let a key set through", out.Code, out.Body.String())
			}
		})
	}
}
