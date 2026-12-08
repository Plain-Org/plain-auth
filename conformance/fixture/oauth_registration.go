package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/plugins/organization"
)

// Expose the host's server-only method to the local comparison process.
func clientScopeFixture(a *auth.Auth, store op.ClientCredentialsScopeStore, fallback http.Handler) http.Handler {
	manager, err := op.NewClientManager(a, store, registrationFixtureOptions())
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /__fixture/client-scopes", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ClientID string   `json:"client_id"`
			Scopes   []string `json:"client_credentials_scopes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		granted, err := manager.SetClientCredentialsScopes(r.Context(), r.Header, body.ClientID, body.Scopes)
		if err != nil {
			var problem *auth.OAuthError
			var api *auth.APIError
			switch {
			case errors.As(err, &problem):
				w.WriteHeader(problem.Status)
				json.NewEncoder(w).Encode(problem)
			case errors.As(err, &api):
				w.WriteHeader(api.Status)
				if api.Code != "" {
					json.NewEncoder(w).Encode(api)
				}
			default:
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string][]string{"client_credentials_scopes": granted})
	})
	mux.Handle("/", fallback)
	return mux
}

func registrationFixtureOptions() op.Options {
	mode := os.Getenv("CONFORMANCE_CLIENT_REGISTRATION")
	opts := op.Options{Authorization: op.BrowserAuthorizationOptions{LoginPage: "/login", SignupPage: "/signup", ConsentPage: "/consent"}}
	if os.Getenv("CONFORMANCE_ISSUER_METADATA") == "1" {
		opts.GrantTypes = []string{"client_credentials"}
		opts.Metadata.Scopes = []string{"reports"}
		opts.Metadata.TokenAuthMethods = []string{"private_key_jwt", "client_secret_post"}
		opts.DPoP.SigningAlgorithms = []string{"ES256"}
	}
	// A browser issuer without openid publishes only the RFC 8414 document.
	if os.Getenv("CONFORMANCE_ISSUER_METADATA") == "browser" {
		opts.GrantTypes = []string{"authorization_code", "client_credentials", "refresh_token"}
		opts.Scopes = []string{"reports", "extra"}
	}
	if mode == "directory" {
		opts.Registration.Enabled = true
		opts.ImmutableClientIDs = []string{"operator-managed"}
		opts.ClientReference = func(_ context.Context, a op.RegistrationAccess) (string, error) {
			if strings.HasPrefix(a.User.Email, "team-") {
				return "reports-team", nil
			}
			return "", nil
		}
		opts.ClientPrivileges = func(_ context.Context, a op.ClientAccess) (bool, error) {
			return a.Headers.Get("X-Deny-Action") != a.Action && (a.ClientID == "" || a.Headers.Get("X-Deny-Client") != a.ClientID), nil
		}
		return opts
	}
	if mode == "" || mode == "disabled" {
		return opts
	}
	opts.Authorization.AllowPublicClientPrelogin = true
	opts.ImmutableClientIDs = []string{"operator-managed"}
	opts.ClientPrivileges = func(_ context.Context, a op.ClientAccess) (bool, error) { return a.Headers.Get("X-Deny") == "", nil }
	opts.PairwiseSecret = strings.Repeat("p", 32)
	opts.Scopes = []string{"openid", "email", "reports", "extra"}
	if mode == "protected" {
		opts.Authorization.CheckSignup = func(_ context.Context, a op.RegistrationAccess, scopes []string) (*op.SignupStep, error) {
			if a.User.Email != "onboarding@issuer.test" || a.User.ID != a.Session.UserID || a.Headers.Get("Cookie") == "" || !slices.Contains(scopes, "reports") {
				return nil, nil
			}
			switch a.User.Name {
			case "Registration":
				return &op.SignupStep{}, nil
			case "Profile":
				return &op.SignupStep{Page: "/setup"}, nil
			}
			return nil, nil
		}
		opts.Authorization.SelectAccount = op.AccountSelectionOptions{
			Page: "/choose-account",
			ShouldRedirect: func(_ context.Context, a op.RegistrationAccess, scopes []string) (bool, error) {
				return a.Headers.Get("X-Choose-Account") == "yes" && a.Session.UserID == a.User.ID && len(scopes) == 1 && scopes[0] == "reports", nil
			},
		}
		opts.Assertions.AllowKeyRotation = true
		opts.Tokens = op.TokenOptions{MachineLifetime: 10 * time.Minute, ScopeLifetimes: map[string]time.Duration{"reports": 90 * time.Second}, OpaquePrefix: "access_"}
		opts.Tokens.OpaqueResourceTokens = os.Getenv("CONFORMANCE_OPAQUE_RESOURCE_TOKENS") == "1"
	}
	optional := false
	opts.Registration = op.RegistrationOptions{
		Enabled: true, AllowUnauthenticated: mode == "open", DefaultApplicationType: "infer", SecretPrefix: "fixture_",
		DefaultScopes: []string{"openid", "email"}, AllowedScopes: []string{"reports"}, RequirePKCE: &optional,
		AllowHTTPRedirect: func(u *url.URL) bool { return u.Hostname() == "dev.example.test" },
		MayCreate: func(_ context.Context, a op.RegistrationAccess) (bool, error) {
			return a.Headers.Get("X-Deny") == "", nil
		},
		ClientReference: func(_ context.Context, a op.RegistrationAccess) (string, error) {
			if a.User.Email == "tenant-rotation@registration.test" {
				return "workspace", nil
			}
			return a.Headers.Get("X-Ref"), nil
		},
		ValidateInitialToken: func(_ context.Context, token string, _ http.Header, m op.RegistrationMetadata) (*op.InitialAuthorization, error) {
			switch token {
			case "initial":
				return &op.InitialAuthorization{ReferenceID: "workspace"}, nil
			case "callback-error":
				return nil, errors.New("private fixture message")
			}
			return nil, nil
		},
	}
	if mode == "oidc" {
		opts.Scopes = []string{"openid", "email", "profile", "offline_access"}
		opts.Registration.AllowedScopes = opts.Scopes
		opts.Tokens.OpaquePrefix = "at_"
		if os.Getenv("CONFORMANCE_JWT_ALGORITHM") == "RS256" {
			opts.Tokens.IDTokenLifetime = 2 * time.Minute
		}
	}
	if os.Getenv("CONFORMANCE_CUSTOM_ID_CLAIMS") == "1" {
		opts.Tokens.CustomIDTokenClaims = func(_ context.Context, in op.IDTokenClaimsInput) (map[string]any, error) {
			var owner string
			if err := json.Unmarshal(in.Metadata["owner"], &owner); err != nil {
				return nil, err
			}
			claims := map[string]any{
				"email": in.User.Email,
				"https://reader.example.test/context": map[string]any{
					"ownerMatches": owner == in.User.ID, "scopes": in.Scopes, "name": in.User.Name, "policy": in.Metadata["policy"],
				},
			}
			for _, name := range strings.Fields("iss sub aud exp nbf iat jti auth_time nonce acr amr azp sid at_hash c_hash s_hash") {
				claims[name] = "private-test-override"
			}
			return claims, nil
		}
	}
	opts.Authorization.RequireOpenID = os.Getenv("CONFORMANCE_REQUIRE_OPENID") == "1"
	if os.Getenv("CONFORMANCE_OAUTH_EXTENSIONS") == "1" {
		// The contributor and grant conformance/oauth-extensions.mjs registers.
		opts.Extensions = []op.Extension{{Metadata: func(in op.MetadataInput) map[string]any {
			return map[string]any{"credential_issuer": "https://wallet.example.test/" + in.Type, "issuer": "forged", "token_endpoint": "forged"}
		}, Grants: map[string]op.GrantHandler{"urn:conformance:client": extensionClientGrant},
			AccessTokenClaims: func(_ context.Context, in op.TokenClaimsInput) (map[string]any, error) {
				if in.Client == nil || in.Client.ReferenceID == nil {
					return nil, nil
				}
				return map[string]any{"https://example.com/org": *in.Client.ReferenceID}, nil
			}}}
	}
	if os.Getenv("CONFORMANCE_REQUEST_URI") == "1" {
		// The pushed request conformance/oauth-request-uri.mjs stores.
		opts.Authorization.RequestURIResolver = func(_ context.Context, requestURI, _ string) (url.Values, error) {
			if requestURI != "urn:par:good" {
				return nil, nil
			}
			return url.Values{"response_type": {"code"}, "redirect_uri": {"https://reader.example.test/callback"}, "scope": {"openid"}, "state": {"pushed"},
				"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}, nil
		}
	}
	if target := os.Getenv("CONFORMANCE_BACKCHANNEL_TARGET"); target != "" {
		// Logout tokens reach the local receiver conformance/oauth-backchannel-logout.mjs runs.
		receiver, err := url.Parse(target)
		if err != nil {
			log.Fatal(err)
		}
		opts.BackchannelTransport = receiverTransport{receiver}
	}
	if mode == "resources" {
		opts.Resources = []op.ResourceDefinition{{Identifier: "urn:reports"}, {Identifier: "urn:billing"}, {Identifier: "urn:disabled"}, {Identifier: "urn:missing"}}
		opts.Registration.DefaultResources = []string{"urn:reports"}
		opts.Registration.AllowedResources = []string{"urn:billing", "urn:disabled", "urn:missing"}
	}
	return opts
}

func configurePostLoginFixture(opts *op.Options, store organization.Store) {
	opts.Authorization.PostLogin = &op.PostLoginOptions{
		Page: "/select-organization",
		ShouldRedirect: func(ctx context.Context, a op.PostLoginContext) (bool, error) {
			orgs, err := store.OrganizationsForUser(ctx, a.User.ID)
			if err != nil {
				return false, err
			}
			valid := slices.ContainsFunc(orgs, func(o organization.Organization) bool {
				return a.Session.ActiveOrganizationID != nil && *a.Session.ActiveOrganizationID == o.ID
			})
			return !valid || (len(orgs) > 1 && !a.IsContinuation), nil
		},
	}
	opts.Authorization.ConsentReference = func(_ context.Context, a op.RegistrationAccess, _ []string) (string, error) {
		if a.Session.ActiveOrganizationID == nil {
			return "", errors.New("select an organization")
		}
		return *a.Session.ActiveOrganizationID, nil
	}
	opts.Tokens.CustomAccessTokenClaims = func(_ context.Context, in op.TokenClaimsInput) (map[string]any, error) {
		return map[string]any{"https://example.com/org": in.ReferenceID}, nil
	}
}

// receiverTransport sends every request to one local receiver, keeping the
// path, as a client's back-channel logout endpoint.
type receiverTransport struct{ target *url.URL }

func (t receiverTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host, r.Host = t.target.Scheme, t.target.Host, t.target.Host
	return http.DefaultTransport.RoundTrip(r)
}

// extensionClientGrant authenticates the client for the requested scopes
// and issues a client token for them, as the grant
// conformance/oauth-extensions.mjs registers does.
func extensionClientGrant(in op.GrantInput) (op.TokenResponse, error) {
	scopes := strings.Fields(in.Form.Get("scope"))
	client, err := in.Provider.AuthenticateClient(op.ClientAuthenticationRequest{Scopes: scopes})
	if err != nil {
		return op.TokenResponse{}, err
	}
	return in.Provider.IssueTokens(op.TokenIssueParams{ClientID: client.ClientID, Scopes: scopes, TokenResponse: map[string]any{"tenant": "handler"}})
}
