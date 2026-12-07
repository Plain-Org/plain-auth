package plainauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/Plain-Org/plain-auth/internal/httporigin"
)

// requestScopeKey holds the requestScope of the HTTP request a context
// belongs to.
type requestScopeKey struct{ a *Auth }

// requestScope is what DynamicBaseURL and TrustedOriginsForRequest resolve
// once for a request.
type requestScope struct {
	// origin is the request's public origin in DynamicBaseURL mode, and
	// matched reports that it came from an allowed host, not the fallback.
	origin  string
	matched bool
	// reached is the origin of the host the request reached, from its Host
	// or a trusted X-Forwarded-Host, whether allowed or not.
	reached string
	// origins are the rules TrustedOriginsForRequest added, and added the
	// patterns they were compiled from.
	origins []httporigin.Rule
	added   []string
}

// CheckRequestOrigin applies the handler's cross-site request check to a
// request the application serves itself, such as its own route that
// changes state for a cookie-authenticated browser. Direct Go calls skip
// the check the handler applies, so a host route should call this first. A
// request without cookies passes. One with cookies needs an Origin, or a
// Referer, that is trusted: the base URL, TrustedOrigins,
// TrustedOriginsForRequest or, with DynamicBaseURL, an allowed host it
// reached. A null Origin passes only as a same-origin request. Otherwise it
// returns a 403 *APIError with code INVALID_ORIGIN or MISSING_OR_NULL_ORIGIN.
// With DisableCSRFCheck it returns nil.
func (a *Auth) CheckRequestOrigin(r *http.Request) error {
	scoped, err := a.withRequestScope(r)
	if err != nil {
		return err
	}
	return a.validateRequestOrigin(scoped, false)
}

// withRequestScope resolves the request's origin and its added trusted
// origins once. A nested dispatch of the same request keeps its scope.
func (a *Auth) withRequestScope(r *http.Request) (*http.Request, error) {
	if (a.dynamic == nil && a.opts.TrustedOriginsForRequest == nil) || r.Context().Value(requestScopeKey{a}) != nil {
		return r, nil
	}
	scope := &requestScope{}
	if a.dynamic != nil {
		if err := a.resolveOrigin(r, scope); err != nil {
			return nil, err
		}
	}
	if a.opts.TrustedOriginsForRequest != nil {
		added, rules, err := a.requestTrustedOrigins(r)
		if err != nil {
			return nil, err
		}
		scope.added, scope.origins = added, rules
	}
	return r.WithContext(context.WithValue(r.Context(), requestScopeKey{a}, scope)), nil
}

// requestTrustedOrigins runs TrustedOriginsForRequest for r and returns the
// patterns it added with their compiled rules.
func (a *Auth) requestTrustedOrigins(r *http.Request) ([]string, []httporigin.Rule, error) {
	list, err := a.opts.TrustedOriginsForRequest(accountObserverRequest(r.Context(), r))
	var problem *APIError
	if errors.As(err, &problem) && problem != nil && problem.Status >= 400 && problem.Status <= 599 {
		return nil, nil, problem
	}
	if err != nil {
		a.Logger().ErrorContext(r.Context(), "auth: TrustedOriginsForRequest failed")
		// %v keeps the host's text for OnAPIError but not its error types,
		// so the response is always a generic 500.
		return nil, nil, fmt.Errorf("auth: TrustedOriginsForRequest: %v", err)
	}
	list = slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == "" })
	rules, err := httporigin.Compile("TrustedOriginsForRequest", list)
	if err != nil {
		a.Logger().ErrorContext(r.Context(), "auth: TrustedOriginsForRequest returned an invalid origin")
		return nil, nil, err
	}
	return list, rules, nil
}

// TrustedOrigins returns the origin patterns trusted on every request, in
// the order another runtime lists them: the DynamicBaseURL allowed hosts on
// the schemes they serve, the BaseURL origin or the DynamicBaseURL
// fallback's, then TrustedOrigins and AUTH_TRUSTED_ORIGINS. Endpoint code
// uses EndpointContext.TrustedOrigins, which adds the origins
// TrustedOriginsForRequest returned.
func (a *Auth) TrustedOrigins() []string {
	hosts := 0
	if a.dynamic != nil {
		hosts = a.dynamic.hostOrigins
	}
	list := slices.Clone(a.opts.TrustedOrigins[:hosts])
	if base, err := url.Parse(a.opts.BaseURL); err == nil && a.opts.BaseURL != "" {
		if origin := httporigin.Canonical(base); origin != "" {
			list = append(list, origin)
		}
	}
	return append(list, a.opts.TrustedOrigins[hosts:]...)
}

// IsTrustedOrigin reports whether raw matches a trusted origin, as browser
// requests and callbacks are checked, or, with allowRelativePaths, is a safe
// path on this instance: one leading slash, and no backslash, control
// character or encoded separator. DisableOriginCheck does not change the
// answer. Endpoint code uses EndpointContext.IsTrustedOrigin, which also
// trusts the origins TrustedOriginsForRequest added.
func (a *Auth) IsTrustedOrigin(raw string, allowRelativePaths bool) bool {
	return a.trustedTarget(context.Background(), raw, allowRelativePaths, false)
}

// originRules returns the static trusted origins, followed by any that
// TrustedOriginsForRequest added for the request ctx belongs to.
func (a *Auth) originRules(ctx context.Context) []httporigin.Rule {
	s, _ := ctx.Value(requestScopeKey{a}).(*requestScope)
	if s == nil || len(s.origins) == 0 {
		return a.trustedOrigins
	}
	return slices.Concat(a.trustedOrigins, s.origins)
}
