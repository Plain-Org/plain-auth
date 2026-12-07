package plainauth

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/Plain-Org/plain-auth/internal/httporigin"
)

// browserSignInReady reports whether p can start a browser sign-in: a
// provider that needs a client secret for its code exchange has one, or
// another token endpoint authentication.
func (p OAuthProvider) browserSignInReady() bool {
	return !p.RequireClientSecret || p.TokenEndpointAuth.Method != "" || p.Config.ClientID != "" && p.Config.ClientSecret != ""
}

// authorizationEndpointKey is an HTTPS URL's origin and escaped path, the
// part of a provider's authorization endpoint every sign-in URL keeps.
func authorizationEndpointKey(u *url.URL) string {
	origin := httporigin.Canonical(u)
	if origin == "" || u.Scheme != "https" {
		return ""
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return origin + path
}

// authorizationEndpoints maps each browser-ready provider's HTTPS
// authorization endpoint to the IDs of the providers that use it. It is
// built once in New and calls no host code.
func authorizationEndpoints(providers map[string]OAuthProvider) map[string][]string {
	out := map[string][]string{}
	for id, p := range providers {
		raw := p.Config.Endpoint.AuthURL
		u, err := url.Parse(raw)
		if !p.browserSignInReady() || err != nil || strings.Contains(raw, "#") {
			continue
		}
		if key := authorizationEndpointKey(u); key != "" {
			out[key] = append(out[key], id)
		}
	}
	for _, ids := range out {
		slices.Sort(ids)
	}
	return out
}

// IsOAuthAuthorizationEndpoint reports whether raw is an HTTPS URL on the
// authorization endpoint, origin and path, of a configured provider that can
// start a browser sign-in. The endpoints come from each provider's
// Config.Endpoint.AuthURL when New runs.
func (a *Auth) IsOAuthAuthorizationEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(a.authorizationEndpoints[authorizationEndpointKey(u)]) > 0
}

// PendingOAuthFlow returns the unexpired browser sign-in that the
// oauth_state cookie value names for the state of authorizationURL, an
// authorization URL a configured provider issued. It is read-only: it
// spends nothing and runs no hooks. Under the database strategy a finished
// sign-in no longer qualifies; under the cookie strategy its value stays
// valid until it expires. Only a sign-in started without a session
// qualifies: one started from a session, an anonymous one included, a link,
// a login behind the OAuth provider's pages or the OAuth proxy, or a flow
// that does not match answers ErrNotFound. The database strategy needs an
// OAuthFlowFinder store. A native app's browser handoff uses it before it
// plants the cookie, so it cannot plant one for someone else's flow.
func (a *Auth) PendingOAuthFlow(ctx context.Context, authorizationURL, cookieValue string) (OAuthState, error) {
	u, err := url.Parse(authorizationURL)
	if err != nil || cookieValue == "" {
		return OAuthState{}, ErrNotFound
	}
	providers := a.authorizationEndpoints[authorizationEndpointKey(u)]
	state := u.Query().Get("state")
	if len(providers) == 0 || state == "" {
		return OAuthState{}, ErrNotFound
	}
	now := a.now().UTC()
	// A session-free flow's binding is the browser value and provider alone.
	sessionFree := func(browser, provider string) string { return digest(browser + "\x00" + provider + "\x00") }
	var flow OAuthFlow
	found, browser := false, cookieValue
	if a.opts.OAuthStateStrategy == OAuthStateCookie {
		raw, err := a.openRecord(oauthStatePurpose("oauth_state"), cookieValue)
		var sealed sealedOAuthFlow
		if err == nil && json.Unmarshal(raw, &sealed) == nil && sealed.Flow.State == state && sealed.Flow.ExpiresAt.After(now) &&
			slices.Contains(providers, sealed.Flow.Provider) && hmac.Equal([]byte(sessionFree(sealed.Browser, sealed.Flow.Provider)), []byte(sealed.Flow.Binding)) {
			flow, found, browser = sealed.Flow, true, sealed.Browser
		}
	} else if finder, ok := a.opts.Store.(OAuthFlowFinder); ok {
		for _, id := range providers {
			f, err := finder.FindOAuthFlow(ctx, state, sessionFree(cookieValue, id), now)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return OAuthState{}, err
			}
			flow, found = f, true
			break
		}
	}
	// A guest's sign-in, whose browser value beginBrowserOAuth marks, links
	// the guest into the account it reaches, so a planted one would hand the
	// guest's data to whoever finishes it.
	guest := strings.HasPrefix(browser, "guest-")
	if !found || guest || flow.LinkUserID != "" || flow.IssuerLoginQuery != "" || flow.ProxyOrigin != "" {
		return OAuthState{}, ErrNotFound
	}
	return OAuthState{CallbackURL: flow.CallbackURL, NewUserURL: flow.NewUserCallbackURL, ErrorURL: flow.ErrorCallbackURL, RequestSignUp: flow.RequestSignUp, ExpiresAt: flow.ExpiresAt}, nil
}
