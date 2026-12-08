package oauthprovider

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	auth "github.com/Plain-Org/plain-auth"
)

// TokenClaimsInput describes one access-token issuance to a claims
// contributor. User is nil for a client token.
type TokenClaimsInput struct {
	User      *auth.User
	ClientID  string
	Scopes    []string
	GrantType string
	Resources []string
	// Metadata is the registered client's metadata object.
	Metadata map[string]json.RawMessage
	// UserFields holds the account's configured attributes for ID-token
	// contributors.
	UserFields map[string]json.RawMessage
	// ReferenceID is the tenant the user's consent was given for, from
	// Authorization.ConsentReference. SessionID is the live session a
	// user's tokens are issued for. Both are empty for client tokens.
	ReferenceID, SessionID string
	// Client is the client's registration as the client directory reads
	// it; Client.ReferenceID is the client's owner from ClientReference,
	// not the consent tenant ReferenceID. It is nil when the store does not
	// implement ClientDirectoryStore.
	Client *ClientDetails
}

// claimsClient reads the client a claims contributor sees, resolving a
// discovered client as ProviderAPI.Client does. A missing client answers
// ErrClientNotFound.
func (opts Options) claimsClient(c auth.EndpointContext, clientID string) (*ClientDetails, error) {
	store, ok := c.Store().(ClientDirectoryStore)
	if !ok {
		return nil, nil
	}
	c, err := opts.discoverRequestClient(c, clientID)
	if err != nil {
		return nil, err
	}
	client, err := store.LookupOAuthClient(c.Request.Context(), clientID)
	if err != nil {
		return nil, err
	}
	return &client, nil
}

// issuanceClient reads the client for contributors at issuance, where a
// missing client fails the request.
func (opts Options) issuanceClient(c auth.EndpointContext, clientID string) (*ClientDetails, error) {
	client, err := opts.claimsClient(c, clientID)
	if errors.Is(err, ErrClientNotFound) {
		return nil, invalidClient("client not found")
	}
	return client, err
}

// TokenClaimsFunc contributes application claims to an access token. It runs
// outside store transactions; an error aborts issuance and leaves the code or
// refresh token usable, where another runtime has already spent the code
// (safety). It runs again for an
// opaque access token at introspection, validation and UserInfo, where an
// *auth.APIError reports the token inactive and any other error fails the
// request.
type TokenClaimsFunc func(context.Context, TokenClaimsInput) (map[string]any, error)

// providerClaim reports a protocol claim the issuer owns, including one a
// particular grant omits.
func providerClaim(name string) bool {
	switch name {
	case "active", "azp", "sid", "token_type":
		return true
	}
	return reservedAccessClaim(name)
}

// signedAccessClaim reports a claim a contributor may not set on a signed
// access token: the reserved set, and nbf, which the signer owns here; another
// runtime signs a contributed nbf.
func signedAccessClaim(name string) bool {
	return name == "nbf" || reservedAccessClaim(name)
}

// reservedAccessClaim reports a claim no contributor may set on an access
// token, the same set another runtime strips. The signer still writes azp
// and sid where the grant has them.
func reservedAccessClaim(name string) bool {
	switch name {
	case "iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "auth_time", "acr", "amr", "cnf":
		return true
	}
	return false
}

// accessTokenClaims merges the claim contributors lowest first, as another
// runtime does: each extension in order, where the first keeps a shared
// name with a warning, then an extension grant's per-issuance claims, then
// Tokens.CustomAccessTokenClaims. Resource claims
// and the issuer's own claims are applied above them by the caller; names
// the issuer owns are dropped here with a warning.
func (opts Options) accessTokenClaims(c auth.EndpointContext, in TokenClaimsInput, perIssuance map[string]any) (map[string]any, error) {
	ctx := c.Request.Context()
	claims := map[string]any{}
	var ignored []string
	add := func(extra map[string]any, extension bool) {
		for name, value := range extra {
			if signedAccessClaim(name) {
				ignored = append(ignored, name)
				continue
			}
			if _, taken := claims[name]; taken && extension {
				c.Auth.Logger().WarnContext(ctx, "OAuth provider extensions supplied the same access token claim", "claim", name)
				continue
			}
			claims[name] = value
		}
	}
	for _, extension := range opts.Extensions {
		if extension.AccessTokenClaims == nil {
			continue
		}
		extra, err := extension.AccessTokenClaims(ctx, in)
		if err != nil {
			return nil, err
		}
		add(extra, true)
	}
	// An extension grant's own claims sit above the extensions' and below
	// the host's, as in another runtime.
	add(perIssuance, false)
	if opts.Tokens.CustomAccessTokenClaims != nil {
		extra, err := opts.Tokens.CustomAccessTokenClaims(ctx, in)
		if err != nil {
			return nil, err
		}
		add(extra, false)
	}
	if len(ignored) > 0 {
		slices.Sort(ignored)
		c.Auth.Logger().WarnContext(ctx, "OAuth access token ignored reserved claim names", "claims", slices.Compact(ignored))
	}
	return claims, nil
}
