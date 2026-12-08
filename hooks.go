package plainauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// EndpointHooks run around the mounted HTTP endpoints. Options hooks run
// first, then each plugin's hooks in plugin order.
//
// Before hooks run once a request has passed disabled paths, rate limits, the
// origin check and body decoding, and before the endpoint reads its input.
// After hooks run once the endpoint returns, before the response is written.
// Neither runs for direct Go method calls such as Auth.SignUpEmail.
type EndpointHooks struct {
	Before []EndpointHook
	After  []EndpointHook
}

// EndpointHook runs Run for each endpoint call Match accepts. A nil Match
// accepts every endpoint.
//
// In a before hook, an error rejects the request: it is written as the
// response and neither the endpoint nor the after hooks run. A hook may also
// answer with HookContext.Respond, or edit HookContext.Body and the request's
// query and headers for the endpoint to read.
//
// In an after hook, HookContext.Result and HookContext.Err hold the outcome so
// far and may be replaced. A returned APIError or OAuthError replaces the
// outcome and the remaining after hooks still run.
//
// Any other error, or a panic, ends the call with a 500 response.
type EndpointHook struct {
	Match func(*HookContext) bool
	Run   func(*HookContext) error
}

// HookContext describes one HTTP endpoint call to its hooks. Request is a copy
// of the incoming request, so header and query edits never reach the host's
// request. ResponseHeader collects the response headers and cookies.
type HookContext struct {
	EndpointContext
	// Path is the endpoint's route relative to the auth mount, with
	// ":name" segments, such as "/sign-up/email" or "/reset-password/:token".
	Path string
	// Params holds the values of the ":name" segments in Path.
	Params map[string]string
	// Result and Err hold the endpoint's outcome in after hooks.
	Result any
	Err    error

	requestPath        string
	responded          bool
	oauthServerContext map[string]any
}

// addRequestValue adds a context value to the request later hooks get.
func (c *HookContext) addRequestValue(key, value any) {
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), key, value))
}

// AddOAuthServerContext keeps values with the browser OAuth flow this request
// starts. OAuthState.ServerContext returns them to the start's after hooks
// and to the callback. Call it from a before hook on /sign-in/social,
// /link-social or /oauth-popup/start, or on a plugin endpoint that calls
// EndpointContext.BeginSocialSignIn. The browser cannot read, set or change
// the values, but the database strategy stores them as plain JSON, so keep
// secrets out. Calls merge, and a later value for a key replaces an earlier
// one. The values are kept as JSON, so numbers come back as float64, and a
// value JSON cannot encode fails the start. A request that starts no browser
// flow, such as an ID-token sign-in, keeps none, and a call after the start
// has built its flow has no effect.
func (c *HookContext) AddOAuthServerContext(values map[string]any) {
	if c.oauthServerContext == nil {
		c.oauthServerContext = make(map[string]any, len(values))
	}
	maps.Copy(c.oauthServerContext, values)
}

// AddResultField adds name, with value, to the JSON object an after hook's
// Result is written as, after its other fields, which keep their order and
// values; Result becomes a json.RawMessage. It reports false and leaves
// Result as it is when Result is not written as a JSON object (nil, a
// Redirect, HTMLPage, XMLDocument, EmptyResponse, or a dispatch to another
// endpoint such as an OAuth login continuation), when the object already has
// the field, or when value cannot be encoded.
func (c *HookContext) AddResultField(name string, value any) bool {
	switch c.Result.(type) {
	case nil, Redirect, HTMLPage, XMLDocument, EmptyResponse, oauthAuthorizationDispatch, enterpriseIssuerLogin:
		return false
	}
	raw, err := json.Marshal(c.Result)
	if err != nil {
		return false
	}
	raw = bytes.TrimSpace(raw)
	var fields map[string]json.RawMessage
	if len(raw) < 2 || raw[0] != '{' || json.Unmarshal(raw, &fields) != nil {
		return false
	}
	if _, taken := fields[name]; taken {
		return false
	}
	key, _ := json.Marshal(name)
	encoded, err := json.Marshal(value)
	if err != nil {
		return false
	}
	out := append([]byte{}, raw[:len(raw)-1]...)
	if len(fields) > 0 {
		out = append(out, ',')
	}
	out = append(append(append(append(out, key...), ':'), encoded...), '}')
	c.Result = json.RawMessage(out)
	return true
}

// Respond answers the request with result from a before hook. The remaining
// before hooks, the endpoint and the after hooks do not run. A result is
// written as JSON unless it is a Redirect, HTMLPage, XMLDocument or
// EmptyResponse.
func (c *HookContext) Respond(result any) {
	c.Result, c.Err, c.responded = result, nil, true
}

// NewSession returns the session whose cookie this response issues, or nil
// when it issues none. Use it in after hooks, for example to notify a new
// user after sign-up. It is nil after a failed sign-in, after a sign-out and
// after DeleteSessionCookie.
func (c *HookContext) NewSession() (*SessionResult, error) {
	token := c.Auth.issuedSessionToken(c.ResponseHeader)
	if token == "" {
		return nil, nil
	}
	return c.Auth.sessionForToken(c.Request.Context(), token)
}

// SetCookie adds a Set-Cookie header to the response. Auth.Cookie and
// Auth.SignedCookie build cookies with the instance's prefix and attributes.
func (c *HookContext) SetCookie(cookie *http.Cookie) {
	if line := cookie.String(); line != "" {
		c.ResponseHeader.Add("Set-Cookie", line)
	}
}

// DeleteSessionCookie removes the session cookies and the Set-Auth-Token
// header this response would issue, including the multi-session cookie for
// the new session, and expires the browser's session cookies instead. Call it
// when an after hook turns a successful sign-in into an error.
func (c *HookContext) DeleteSessionCookie() {
	issued := c.Auth.issuedSessionToken(c.ResponseHeader)
	expired := make(http.Header)
	c.Auth.expireSessionCookieHeaders(expired, c.Request)
	if issued != "" && c.Auth.deviceSessions != nil {
		c.Auth.clearDeviceCookie(expired, c.Request, issued)
	}
	names := map[string]bool{}
	for _, line := range expired.Values("Set-Cookie") {
		if cookie, err := http.ParseSetCookie(line); err == nil {
			names[cookie.Name] = true
		}
	}
	var kept []string
	for _, line := range c.ResponseHeader.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(line)
		if err == nil && (names[cookie.Name] || names[chunkedCookieBase(cookie.Name)]) {
			continue
		}
		kept = append(kept, line)
	}
	c.ResponseHeader.Del("Set-Cookie")
	c.ResponseHeader.Del("Set-Auth-Token")
	for _, line := range append(kept, expired.Values("Set-Cookie")...) {
		c.ResponseHeader.Add("Set-Cookie", line)
	}
}

// chunkedCookieBase returns the cookie name a "<name>.<index>" chunk belongs to.
func chunkedCookieBase(name string) string {
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		if _, err := strconv.ParseUint(name[i+1:], 10, 53); err == nil {
			return name[:i]
		}
	}
	return name
}

type boundHook struct {
	EndpointHook
	source string
	// phase is "before" or "after", and pattern the path of a plugin
	// middleware, which names its span.
	phase, pattern string
}

func endpointHooks(opts Options) (before, after []boundHook) {
	add := func(hooks EndpointHooks, source string) {
		for _, h := range hooks.Before {
			before = append(before, boundHook{EndpointHook: h, source: source, phase: "before"})
		}
		for _, h := range hooks.After {
			after = append(after, boundHook{EndpointHook: h, source: source, phase: "after"})
		}
	}
	before = middlewareHooks(opts.Plugins)
	add(opts.Hooks, "user")
	for _, p := range opts.Plugins {
		add(p.Hooks, "plugin:"+p.ID)
	}
	return before, after
}

func validEndpointHooks(hooks EndpointHooks, source string) error {
	for _, list := range [][]EndpointHook{hooks.Before, hooks.After} {
		for _, h := range list {
			if h.Run == nil {
				return fmt.Errorf("auth: %s endpoint hook needs Run", source)
			}
		}
	}
	return nil
}

// errHookFailed answers a hook panic or an internal hook error.
var errHookFailed = errors.New("auth: endpoint hook failed")

// runHook runs Match and Run for one hook and reports whether the hook matched.
func (a *Auth) runHook(h boundHook, c *HookContext) (matched bool, err error) {
	defer func() {
		if p := recover(); p != nil {
			a.Logger().ErrorContext(c.Request.Context(), "auth: endpoint hook panicked", "source", h.source, "path", c.Path, "panic", p)
			err = errHookFailed
		}
	}()
	if h.Match != nil && !h.Match(c) {
		return false, nil
	}
	if a.opts.Tracer == nil {
		return true, h.Run(c)
	}
	name := "hook " + h.phase + " " + c.Path + " " + h.source
	attrs := []slog.Attr{slog.String(attrHookType, h.phase), slog.String(attrRoute, c.Path), slog.String(attrContext, h.source)}
	if h.pattern != "" {
		name = "middleware " + h.pattern + " " + strings.TrimPrefix(h.source, "plugin:")
		attrs = []slog.Attr{slog.String(attrHookType, "middleware"), slog.String(attrRoute, h.pattern), slog.String(attrContext, h.source)}
	}
	// A hook span has no children: the request keeps the endpoint's
	// context, so a hook that adds a value to it never carries an ended
	// span into later work.
	return true, a.traced(c.Request.Context(), name, attrs, func(context.Context) error { return h.Run(c) })
}

// publicError reports whether writeAuthError answers err with its own status
// rather than a generic 500.
func publicError(err error) bool {
	var status interface{ statusOnlyCode() int }
	var oauthErr *OAuthError
	var apiErr *APIError
	return errors.As(err, &status) || errors.As(err, &oauthErr) && oauthErr.Status >= 400 && oauthErr.Status <= 599 || errors.As(err, &apiErr)
}

// callEndpoint runs the endpoint hooks around endpoint and returns the final
// outcome. path is the route template and actual the request's mount-relative
// path, which supplies the template's parameters. With a Tracer, the call
// runs in a "{METHOD} {route}" span and the endpoint in a "handler {route}"
// span below it.
func (a *Auth) callEndpoint(w http.ResponseWriter, r *http.Request, path, actual string, body wireBody, endpoint func(*http.Request, wireBody) (any, error)) (any, error) {
	if a.opts.Tracer == nil {
		return a.dispatchEndpoint(w, r, path, actual, body, endpoint, nil)
	}
	var out any
	var outErr error
	_ = a.traced(r.Context(), r.Method+" "+path, []slog.Attr{slog.String(attrRoute, path)}, func(ctx context.Context) error {
		// The span fails, as in another runtime, when a before hook refuses
		// the call or the client is not shown an answer for the error.
		rejected := false
		out, outErr = a.dispatchEndpoint(w, r.WithContext(ctx), path, actual, body, endpoint, &rejected)
		if outErr != nil && (rejected || shownError(outErr) == nil) {
			return outErr
		}
		return nil
	})
	return out, outErr
}

// tracedHandler calls endpoint in a "handler {route}" span on a copy of req
// that carries the span, for a call without hooks.
func (a *Auth) tracedHandler(req *http.Request, path string, body wireBody, endpoint func(*http.Request, wireBody) (any, error)) (any, error) {
	var out any
	var err error
	_ = a.traced(req.Context(), "handler "+path, []slog.Attr{slog.String(attrRoute, path)}, func(ctx context.Context) error {
		handler := &handlerContext{Context: ctx, before: req.Context()}
		defer handler.ended.Store(true)
		out, err = endpoint(req.WithContext(handler), body)
		return err
	})
	return out, err
}

// dispatchEndpoint is callEndpoint without its spans. rejected, when not
// nil, reports a before hook's error.
func (a *Auth) dispatchEndpoint(w http.ResponseWriter, r *http.Request, path, actual string, body wireBody, endpoint func(*http.Request, wireBody) (any, error), rejected *bool) (any, error) {
	if a.admin != nil && a.admin.BannedUserMessageFunc != nil {
		inner := endpoint
		endpoint = func(r *http.Request, b wireBody) (any, error) {
			out, err := inner(r, b)
			// The store call has returned. Build a banned account's message
			// here so after hooks, OnAPIError and the response all see it.
			return out, a.bannedUserMessage(r.Context(), err)
		}
	}
	if len(a.beforeHooks) == 0 && len(a.afterHooks) == 0 && !a.dbHooks.set() && a.opts.ValidateUserInfo == nil {
		if a.opts.Tracer == nil {
			return endpoint(r, body)
		}
		return a.tracedHandler(r, path, body, endpoint)
	}
	c := &HookContext{
		EndpointContext: EndpointContext{Auth: a, Body: body, ResponseHeader: w.Header()},
		Path:            path,
		Params:          routeParams(path, actual),
		requestPath:     actual,
	}
	// Database hooks find the endpoint call through the request context.
	c.Request = r.Clone(context.WithValue(r.Context(), hookContextKey{a}, c))
	ran := false
	for _, h := range a.beforeHooks {
		matched, err := a.runHook(h, c)
		if err != nil {
			if rejected != nil {
				*rejected = true
			}
			return nil, hookError(err)
		}
		ran = ran || matched
		if c.responded {
			return c.Result, nil
		}
	}
	if ran && c.Request.Method != http.MethodGet {
		// A hook may have written a callback from another source into the input.
		if err := a.validateRouteCallbacks(c.Request.Context(), c.Path, wireBody(c.Body), c.Request.URL.Query()); err != nil {
			return nil, err
		}
	}
	if a.opts.Tracer == nil {
		c.Result, c.Err = endpoint(c.Request, wireBody(c.Body))
	} else {
		// The handler and the database hooks it causes share one request
		// carrying the handler span. The after hooks then get the request
		// as the handler and its hooks left it, as without a Tracer, but
		// with the tracer's own values from before the handler, so work
		// they start nests under the endpoint span, not the ended one.
		parent := c.Request.Context()
		_ = a.traced(parent, "handler "+path, []slog.Attr{slog.String(attrRoute, path)}, func(ctx context.Context) error {
			handler := &handlerContext{Context: ctx, before: parent}
			// The span ends, or the handler panics, only after this.
			defer handler.ended.Store(true)
			c.Request = c.Request.WithContext(handler)
			c.Result, c.Err = endpoint(c.Request, wireBody(c.Body))
			return c.Err
		})
	}
	if c.Err != nil && !publicError(c.Err) {
		return nil, c.Err
	}
	for _, h := range a.afterHooks {
		if _, err := a.runHook(h, c); err != nil {
			if !publicError(err) {
				return nil, hookError(err)
			}
			c.Result, c.Err = nil, err
		}
	}
	if c.Err != nil {
		return nil, c.Err
	}
	return c.Result, nil
}

func hookError(err error) error {
	if publicError(err) {
		return err
	}
	return fmt.Errorf("%w: %w", errHookFailed, err)
}

// routeParams maps each ":name" segment of template to the matching segment of path.
func routeParams(template, path string) map[string]string {
	if !strings.Contains(template, "/:") {
		return nil
	}
	names, values := strings.Split(template, "/"), strings.Split(path, "/")
	if len(names) != len(values) {
		return nil
	}
	params := make(map[string]string)
	for i, name := range names {
		if key, ok := strings.CutPrefix(name, ":"); ok {
			value, err := url.PathUnescape(values[i])
			if err != nil {
				value = values[i]
			}
			params[key] = value
		}
	}
	return params
}
