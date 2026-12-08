package oauthprovider

import (
	"context"
	"errors"

	auth "github.com/Plain-Org/plain-auth"
)

// ValidateAccessToken returns an access token's introspection payload,
// which may be inactive, as another runtime's validateAccessToken does: its
// sub is the account ID, not the pairwise subject introspection presents. A
// non-empty clientID sees the token as that client would at the
// introspection endpoint, the issuer or a client linked to one of its
// resources, without authenticating it, and an unregistered one sees it
// inactive; an empty one sees it as the issuer does. A refresh token is
// never active here, and an unknown token, or one a claims callback
// refuses, is inactive, where another runtime refuses it (simplicity).
func (p *ProviderAPI) ValidateAccessToken(token, clientID string) (map[string]any, error) {
	if clientID == "" {
		return p.issuerView(token)
	}
	// The caller and the token's client resolve through the discoveries,
	// as at the introspection endpoint.
	c, err := p.opts.discoverRequestClient(p.c, clientID)
	if err != nil {
		return nil, err
	}
	p.c = c
	opts := p.opts
	ctx := c.Request.Context()
	inactive := map[string]any{"active": false}
	userInfoURL := c.Auth.PublicURL() + "/oauth2/userinfo"
	claims, signed, err := c.OAuthJWTPayload(token)
	if err != nil {
		return nil, err
	}
	if signed {
		grant, valid := signedGrant(claims)
		store, ok := c.Store().(SignedAccessIntrospectionStore)
		if !valid || !ok {
			return inactive, nil
		}
		var owner *SignedGrantClient
		p.c, err = opts.retryResolved(c, func(ctx context.Context) (err error) {
			_, owner, err = store.InspectSignedAccessGrant(ctx, clientID, userInfoURL, grant)
			return err
		})
		if errors.Is(err, ErrClientNotFound) {
			return inactive, nil
		}
		if err != nil || owner == nil {
			return inactive, err
		}
		claims["active"], claims["client_id"], claims["token_type"] = true, grant.ClientID, "Bearer"
		cnf, _ := claims["cnf"].(map[string]any)
		addTokenConfirmation(claims, cnf)
		return claims, nil
	}
	store, ok := c.Store().(OpaqueAccessIntrospectionStore)
	if !ok {
		return nil, &auth.APIError{Status: 501, Code: "OAUTH_INTROSPECTION_STORE_UNAVAILABLE", Message: "The configured store does not support OAuth token introspection"}
	}
	digest, err := opts.Tokens.storedTokenDigest(ctx, token, StoredAccessToken)
	if err != nil || digest == "" {
		return inactive, err
	}
	var access *OpaqueAccessTokenRecord
	p.c, err = opts.retryResolved(c, func(ctx context.Context) (err error) {
		_, access, _, err = store.InspectOpaqueAccessToken(ctx, clientID, digest, userInfoURL)
		return err
	})
	if errors.Is(err, ErrClientNotFound) {
		return inactive, nil
	}
	if err != nil {
		return nil, err
	}
	claims = opaqueAccessClaims(access, digest, c.Auth.OAuthIssuer(), userInfoURL)
	if claims["active"] != true {
		return claims, nil
	}
	if active, err := opts.addContributedClaims(p.c, claims, access, nil, digest, userInfoURL); err != nil || !active {
		return inactive, err
	}
	return claims, nil
}

// issuerView validates a token through the issuer's own lookup, the one
// UserInfo uses.
func (p *ProviderAPI) issuerView(token string) (map[string]any, error) {
	c, opts := p.c, p.opts
	store, ok := c.Store().(UserInfoStore)
	if !ok {
		return nil, &auth.APIError{Status: 501, Code: "OAUTH_USERINFO_STORE_UNAVAILABLE", Message: "The configured store does not support OAuth UserInfo"}
	}
	record, claims, err := opts.userInfoAccess(c, store, token, c.Auth.PublicURL()+"/oauth2/userinfo")
	if err != nil || record == nil {
		return map[string]any{"active": false}, err
	}
	return claims, nil
}

// RequireActiveAccessToken returns an active token's payload, as
// ValidateAccessToken does, and refuses any other with 401 invalid_token
// and a Bearer challenge. It checks the token, not a DPoP proof.
func (p *ProviderAPI) RequireActiveAccessToken(token, clientID string) (map[string]any, error) {
	claims, err := p.ValidateAccessToken(token, clientID)
	if err != nil {
		return nil, err
	}
	if claims["active"] != true {
		h := p.c.ResponseHeader
		h.Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="Invalid access token"`)
		h.Add("Access-Control-Expose-Headers", "WWW-Authenticate")
		return nil, registrationProblem(401, "invalid_token", "Invalid access token")
	}
	return claims, nil
}
