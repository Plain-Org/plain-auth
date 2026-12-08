// Package expo serves native apps that use the released Expo client: it
// takes the app's origin from the Expo-Origin header, opens a provider's
// sign-in page in the app's browser session, and hands the cookies of a
// browser sign-in to the app's deep link.
package expo

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/internal/httporigin"
)

// Options configures the plugin.
type Options struct {
	// DisableOriginOverride stops copying the Expo-Origin header into a
	// request that has no Origin header.
	DisableOriginOverride bool
}

// deepLinkRoutes are the routes whose redirect to the app carries the
// sign-in's cookies. Exact templates keep the OAuth proxy's completion out,
// where another runtime matches route prefixes.
var deepLinkRoutes = map[string]bool{"/callback/:id": true, "/magic-link/verify": true, "/verify-email": true}

// New returns the plugin. List it after the other plugins, so its after
// hook sees the cookies they set.
func New(o Options) auth.Plugin {
	p := auth.Plugin{ID: "expo",
		Endpoints: []auth.Endpoint{{Method: http.MethodGet, Path: "/expo-authorization-proxy", Handler: proxy}},
		Hooks: auth.EndpointHooks{After: []auth.EndpointHook{{
			Match: func(c *auth.HookContext) bool { return deepLinkRoutes[c.Path] },
			Run:   forwardCookies,
		}}},
	}
	if !o.DisableOriginOverride {
		p.OnRequest = copyExpoOrigin
	}
	return p
}

// copyExpoOrigin lets a native app pass the origin checks: a request without
// an Origin header takes the Expo-Origin header's value, which must then be
// a trusted origin like any other.
func copyExpoOrigin(c auth.RequestContext) error {
	h := c.Request.Header
	if len(h.Values("Origin")) == 0 {
		if v := strings.Join(h.Values("Expo-Origin"), ", "); v != "" {
			h.Set("Origin", v)
		}
	}
	return nil
}

// appURL reports whether raw is an absolute URL on a trusted app scheme:
// not HTTP(S), whose URLs reach logs and pages, and not a browser
// extension, whose pages keep their URLs in history.
func appURL(c auth.EndpointContext, raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.IsAbs() && u.Scheme != "http" && u.Scheme != "https" && !strings.HasSuffix(u.Scheme, "-extension") &&
		c.IsTrustedOrigin(raw, false)
}

// forwardCookies adds the cookies a sign-in sets to its redirect to a
// trusted app scheme, as the query parameter cookie, in the Set-Cookie text
// the client parses. The browser that followed the link keeps no session of
// its own: it held none, or the redirect would not sign in.
func forwardCookies(c *auth.HookContext) error {
	target, ok := c.Result.(auth.Redirect)
	if !ok || !appURL(c.EndpointContext, string(target)) {
		return nil
	}
	lines := c.ResponseHeader.Values("Set-Cookie")
	if len(lines) == 0 {
		return nil
	}
	c.Result = auth.Redirect(withCookieParam(string(target), strings.Join(lines, ", ")))
	if _, signedIn := c.Auth.SignedCookieValue(c.Request, "session_token"); !signedIn {
		c.DeleteSessionCookie()
	}
	return nil
}

// withCookieParam appends the cookie parameter to an app URL and keeps the
// rest of it byte for byte, so the deep link starts with the callback URL
// the app asked for: the released client matches it by prefix on Android.
// Another runtime re-encodes the whole query in form encoding and replaces
// a cookie parameter in place, which loses that prefix for a query the
// encoding changes, such as one holding a "/"; here a cookie parameter
// already there is dropped.
func withCookieParam(target, text string) string {
	rest, fragment, hasFragment := strings.Cut(target, "#")
	base, query, _ := strings.Cut(rest, "?")
	var parts []string
	if query != "" {
		for _, part := range strings.Split(query, "&") {
			name, _, _ := strings.Cut(part, "=")
			if decoded, err := url.QueryUnescape(name); err != nil || decoded != "cookie" {
				parts = append(parts, part)
			}
		}
	}
	out := base + "?" + strings.Join(append(parts, "cookie="+url.QueryEscape(text)), "&")
	if hasFragment {
		out += "#" + fragment
	}
	return out
}

func invalid(message string) error { return &auth.APIError{Status: 400, Message: message} }

// proxy opens a provider's authorization URL in the app's browser session,
// first planting the app's oauth_state cookie there when it names the
// pending, session-free sign-in that URL belongs to.
func proxy(c auth.EndpointContext) (any, error) {
	q := c.Request.URL.Query()
	for _, name := range []string{"authorizationURL", "oauthState"} {
		if n := len(q[name]); n > 1 || n == 0 && name == "authorizationURL" {
			received := "undefined"
			if n > 1 {
				received = "array"
			}
			return nil, &auth.APIError{Status: 400, Code: "VALIDATION_ERROR", Message: "[query." + name + "] Invalid input: expected string, received " + received}
		}
	}
	raw := q.Get("authorizationURL")
	// A fragment is never part of an authorization endpoint, and a bare
	// trailing "#" parses to an empty fragment, so the raw value is checked.
	if strings.Contains(raw, "#") {
		return nil, invalid("Invalid authorizationURL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || httporigin.Canonical(u) == "" {
		return nil, invalid("Invalid authorizationURL")
	}
	public, err := c.PublicURL()
	if err != nil {
		return nil, err
	}
	if base, err := url.Parse(public); err != nil || httporigin.Canonical(base) == httporigin.Canonical(u) {
		return nil, invalid("Invalid authorizationURL")
	}
	if u.Query().Get("state") == "" || !c.Auth.IsOAuthAuthorizationEndpoint(raw) {
		return nil, invalid("Invalid authorizationURL")
	}
	if value := q.Get("oauthState"); value != "" {
		state, err := c.Auth.PendingOAuthFlow(c.Request.Context(), raw, value)
		if errors.Is(err, auth.ErrNotFound) {
			return nil, invalid("Invalid oauthState")
		}
		if err != nil {
			return nil, err
		}
		// The planted flow can only end at the app.
		if !appURL(c, state.CallbackURL) || state.NewUserURL != "" && !appURL(c, state.NewUserURL) {
			return nil, invalid("Invalid oauthState")
		}
		c.ResponseHeader.Add("Set-Cookie", c.Auth.Cookie("oauth_state", value, 600).String())
	}
	c.ResponseHeader.Set("Referrer-Policy", "no-referrer")
	return auth.Redirect(raw), nil
}
