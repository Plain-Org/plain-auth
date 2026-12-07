package oauthprovider

import (
	"context"
	"net/url"
	"strconv"
	"time"

	auth "github.com/Plain-Org/plain-auth"
)

// RequestState is the pending authorization request a login or consent
// request carries in its signed oauth_query.
type RequestState struct {
	// Query is the authorization request, without the signature, expiry
	// and the provider's own markers.
	Query url.Values
	// SignedAt is when the query was signed, zero when it does not say.
	SignedAt time.Time
	// PostLoginClearedForSession names the session whose post-login step
	// the query already cleared, if any.
	PostLoginClearedForSession string
}

type requestStateKey struct{}

// RequestStateFrom returns the verified authorization request of the
// request ctx belongs to, as another runtime's getOAuthProviderState does,
// for endpoint hooks and handlers. It is false when the request carries no
// valid signed oauth_query.
func RequestStateFrom(ctx context.Context) (RequestState, bool) {
	state, ok := ctx.Value(requestStateKey{}).(RequestState)
	if !ok {
		return RequestState{}, false
	}
	state.Query = cloneValues(state.Query)
	return state, true
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for k, values := range v {
		out[k] = append([]string(nil), values...)
	}
	return out
}

// queryMarkers are the signature, expiry and page markers a signed query
// carries beside the authorization request.
var queryMarkers = []string{"sig", "exp", "ba_iat", "ba_param", "ba_pl", "pa_login", "pa_signup", "pa_select", "pa_client", "pa_post", "pa_post_issuer", "pa_post_binding", "pa_consent"}

// stripQueryMarkers leaves only the authorization request in q.
func stripQueryMarkers(q url.Values) {
	for _, k := range queryMarkers {
		q.Del(k)
	}
}

// requestStateMiddleware records a body's valid signed oauth_query on the
// request before the host's hooks run, on the routes that accept one. An
// invalid one records nothing and is refused by the route that reads it,
// with that route's own answer; a route that does not read one ignores it,
// where another runtime refuses an invalid query on any route.
func requestStateMiddleware() []auth.Middleware {
	var out []auth.Middleware
	for _, path := range []string{"/sign-in/**", "/sign-up/**", "/two-factor/**", "/passkey/verify-authentication", "/organization/set-active", "/organization/set-active-team", "/oauth2/**"} {
		out = append(out, auth.Middleware{Path: path, Run: recordRequestState})
	}
	return out
}

func recordRequestState(c *auth.HookContext) error {
	raw, ok := c.Body["oauth_query"].(string)
	if !ok || raw == "" {
		return nil
	}
	q, err := c.Auth.VerifyOAuthQuery(raw)
	if err != nil {
		return nil
	}
	state := RequestState{PostLoginClearedForSession: q.Get("ba_pl")}
	if ms, err := strconv.ParseInt(q.Get("ba_iat"), 10, 64); err == nil {
		state.SignedAt = time.UnixMilli(ms).UTC()
	}
	stripQueryMarkers(q)
	state.Query = q
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), requestStateKey{}, state))
	return nil
}
