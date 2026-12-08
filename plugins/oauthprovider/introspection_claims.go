package oauthprovider

import (
	"errors"
	"slices"

	auth "github.com/Plain-Org/plain-auth"
)

// addContributedClaims re-derives the extensions' and the host's
// access-token claims for an active opaque access token, as another runtime
// does at introspection, token validation and UserInfo: without a grant type
// or session, from the stored grant, its account and its client's metadata.
// They never replace the resource's or the issuer's claims.
//
// user is the token's account when the caller read it in the token's own
// snapshot; otherwise it is read here. It reports false, for an inactive
// token, when the token's account or client is gone by then, so a
// contributor never sees a user token without its user, and when a
// contributor refuses with an *auth.APIError, as another runtime reports a
// refusal there. Any other error fails the request.
func (opts Options) addContributedClaims(c auth.EndpointContext, claims map[string]any, token *OpaqueAccessTokenRecord, user *auth.User, digest, userInfoURL string) (bool, error) {
	if !opts.contributesAccessClaims() {
		return true, nil
	}
	ctx := c.Request.Context()
	in := TokenClaimsInput{ClientID: token.ClientID, Scopes: slices.Clone(token.Scopes), Resources: slices.Clone(token.Resources), ReferenceID: token.ReferenceID}
	client, err := opts.claimsClient(c, token.ClientID)
	if errors.Is(err, ErrClientNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	in.Client = client
	if reader, ok := c.Store().(MachineClientReader); ok {
		client, err := reader.LookupMachineClient(ctx, token.ClientID)
		if errors.Is(err, ErrClientNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		in.Metadata = client.Metadata
	}
	if token.UserID != "" {
		if user == nil {
			store, ok := c.Store().(UserInfoStore)
			if !ok {
				return false, &auth.APIError{Status: 501, Code: "OAUTH_USERINFO_STORE_UNAVAILABLE", Message: "The configured store does not support OAuth UserInfo"}
			}
			record, err := store.LookupOAuthUserInfo(ctx, UserInfoLookup{Digest: digest, Endpoint: userInfoURL})
			if unresolvedClient(err) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			if record != nil {
				user = record.User
			}
		}
		if user == nil || user.ID != token.UserID {
			return false, nil
		}
		in.User = user
	}
	extra, err := opts.accessTokenClaims(c, in, nil)
	var refusal *auth.APIError
	if errors.As(err, &refusal) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for name, value := range extra {
		if _, taken := claims[name]; !taken && !providerClaim(name) {
			claims[name] = value
		}
	}
	return true, nil
}
