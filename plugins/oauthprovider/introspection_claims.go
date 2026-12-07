package oauthprovider

import (
	"errors"
	"slices"

	auth "github.com/Plain-Org/plain-auth"
)

// addContributedClaims re-derives the extensions' and the host's
// access-token claims for an active opaque access token, as another runtime
// does at introspection: without a grant type or session, from the stored
// grant, its account and its client's metadata. They never replace the
// resource's or the issuer's claims.
func (opts Options) addContributedClaims(c auth.EndpointContext, claims map[string]any, token *OpaqueAccessTokenRecord, digest, userInfoURL string) error {
	if !opts.contributesAccessClaims() {
		return nil
	}
	ctx := c.Request.Context()
	in := TokenClaimsInput{ClientID: token.ClientID, Scopes: slices.Clone(token.Scopes), Resources: slices.Clone(token.Resources), ReferenceID: token.ReferenceID}
	if reader, ok := c.Store().(MachineClientReader); ok {
		client, err := reader.LookupMachineClient(ctx, token.ClientID)
		if err != nil && !errors.Is(err, ErrClientNotFound) {
			return err
		}
		in.Metadata = client.Metadata
	}
	if store, ok := c.Store().(UserInfoStore); ok && token.UserID != "" {
		record, err := store.LookupOAuthUserInfo(ctx, UserInfoLookup{Digest: digest, Endpoint: userInfoURL})
		if err != nil {
			return err
		}
		if record != nil {
			in.User = record.User
		}
	}
	extra, err := opts.accessTokenClaims(c, in, nil)
	if err != nil {
		return err
	}
	for name, value := range extra {
		if _, taken := claims[name]; !taken && !providerClaim(name) {
			claims[name] = value
		}
	}
	return nil
}
