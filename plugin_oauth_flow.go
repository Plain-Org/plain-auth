package plainauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Plain-Org/plain-auth/internal/httporigin"
	"golang.org/x/oauth2"
)

// OAuthCompletion persists the verified identity, account credentials and session
// in one transaction after checking any plugin-owned identity binding.
type OAuthCompletion func(context.Context, string, string, OAuthTokens, User, StoredSession, OAuthLoginOptions) (User, bool, error)

type enterpriseIssuerLoginKey struct{ auth *Auth }
type enterpriseIssuerLogin struct {
	query  string
	resume OAuthLoginContinuation
}

func withEnterpriseIssuerLogin(r *http.Request, a *Auth, query string, resume OAuthLoginContinuation) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), enterpriseIssuerLoginKey{a}, enterpriseIssuerLogin{query, resume}))
}

// BeginSocialSignIn starts a browser sign-in with a configured social
// provider for a plugin endpoint, as POST /sign-in/social does for a body
// that names only the provider and, when set, a callback URL, which must be
// trusted: the flow returns there, or to the base URL's origin, and its
// errors to the error page. It adds the oauth_state cookie to ResponseHeader
// and returns the provider's authorization URL, for the endpoint to answer
// with Redirect. A disabled /sign-in/social answers 404, an untrusted
// callback URL 403 INVALID_CALLBACK_URL and an unknown provider 404
// PROVIDER_NOT_FOUND. The endpoint hooks of /sign-in/social do not run;
// values a before hook on the calling endpoint adds with
// HookContext.AddOAuthServerContext are kept with the flow.
func (c EndpointContext) BeginSocialSignIn(provider, callbackURL string) (string, error) {
	a, r := c.Auth, c.Request
	if _, disabled := a.disabledPaths["/sign-in/social"]; disabled {
		return "", StatusOnlyError(http.StatusNotFound)
	}
	body := wireBody{}
	if callbackURL != "" {
		if !a.trustedURL(r.Context(), callbackURL, true) {
			return "", &APIError{Status: http.StatusForbidden, Code: "INVALID_CALLBACK_URL", Message: "Invalid callbackURL"}
		}
		body["callbackURL"] = callbackURL
	}
	p, err := a.providerConfig(r.Context(), provider)
	if err != nil {
		return "", err
	}
	target, _, err := a.beginBrowserOAuth(c.ResponseHeader, r, p, body, OAuthFlow{Provider: provider}, nil)
	return target, err
}

// BeginEnterpriseFlow keeps the provider reference and browser return
// destinations for the callback. The database strategy stores them and puts
// only a random browser binding in the cookie; OAuthStateCookie seals the
// whole flow into the cookie instead.
func (c EndpointContext) BeginEnterpriseFlow(provider, reference, redirectURI string, signup bool) (OAuthFlow, error) {
	return c.beginEnterpriseFlow(provider, reference, redirectURI, signup, false, 0)
}

// BeginEnterprisePostFlow binds a cross-site form return to an independent
// Secure, SameSite=None cookie. The ordinary session cookie may be absent on
// POST. The flow lasts lifetime, or ten minutes when lifetime is zero.
func (c EndpointContext) BeginEnterprisePostFlow(provider, reference, redirectURI string, signup bool, lifetime time.Duration) (OAuthFlow, error) {
	return c.beginEnterpriseFlow(provider, reference, redirectURI, signup, true, lifetime)
}
func (a *Auth) enterpriseStateCookie(form bool, value string, age int) *http.Cookie {
	if !form {
		return a.oauthCookie("sso_state", value, age)
	}
	cookie := a.oauthCookie("saml_state", value, age)
	cookie.SameSite = http.SameSiteNoneMode
	cookie.Secure = true
	return cookie
}
func (c EndpointContext) beginEnterpriseFlow(provider, reference, redirectURI string, signup, form bool, lifetime time.Duration) (OAuthFlow, error) {
	a := c.Auth
	if lifetime <= 0 {
		lifetime = 10 * time.Minute
	}
	if _, ok := c.Store().(OAuthFlowStore); !ok && a.opts.OAuthStateStrategy != OAuthStateCookie {
		return OAuthFlow{}, errors.New("enterprise sign-in requires an OAuth flow store")
	}
	now := a.now().UTC()
	browser := randomID()
	f := OAuthFlow{State: randomID(), Provider: provider, ProviderReference: reference, RedirectURI: redirectURI, Verifier: oauth2.GenerateVerifier(), Nonce: randomID(), RequestSignUp: signup, ExpiresAt: now.Add(lifetime)}
	// Only the OIDC authorization-code flow carries an issuer request across
	// the provider redirect. The dispatcher has verified this query at entry.
	if login, ok := c.Request.Context().Value(enterpriseIssuerLoginKey{a}).(enterpriseIssuerLogin); !form && ok {
		f.IssuerLoginQuery = login.query
	}
	for field, target := range map[string]*string{"callbackURL": &f.CallbackURL, "errorCallbackURL": &f.ErrorCallbackURL, "newUserCallbackURL": &f.NewUserCallbackURL} {
		raw, present := c.Body[field]
		if !present && field != "callbackURL" {
			continue
		}
		value, ok := raw.(string)
		if !ok || value == "" {
			return OAuthFlow{}, validationError("Invalid " + field)
		}
		resolved, err := c.CallbackURL(value)
		if err != nil {
			return OAuthFlow{}, err
		}
		*target = resolved
	}
	callback, err := url.Parse(redirectURI)
	if err != nil {
		return OAuthFlow{}, err
	}
	namespace := "sso:" + callback.EscapedPath()
	f.Binding = a.oauthBinding(browser, namespace, c.Request)
	if form {
		f.Binding = digest(browser + "\x00" + namespace + "\x00")
	}
	if a.anonymous != nil {
		guest, err := a.guestToken(c.Request)
		if err != nil {
			return OAuthFlow{}, err
		}
		if guest != "" {
			browser = "guest-" + browser
			f.Binding = digest(browser + "\x00" + namespace + "\x00")
			f.AnonymousSessionProof, err = a.sealRecord("guest-oauth:"+f.State, []byte(guest))
			if err != nil {
				return OAuthFlow{}, err
			}
		}
	}
	name := "sso_state"
	if form {
		name = "saml_state"
	}
	if err := a.keepOAuthFlow(c.Request.Context(), c.ResponseHeader, name, a.enterpriseStateCookie(form, "", int(lifetime/time.Second)), browser, f, now); err != nil {
		return OAuthFlow{}, err
	}
	return f, nil
}

// ConsumeEnterpriseFlow accepts the browser-bound state at the auth host and
// callback path originally selected during sign-in. The database strategy
// consumes it once. OAuthStateCookie only expires the cookie, so a captured
// copy stays valid until it expires: a plugin that needs replay protection
// relies on the provider's single-use code or keeps its own receipt. A state
// it cannot use is a 400 INVALID_OAUTH_STATE whose browser error code
// OAuthStateFailure returns.
func (c *EndpointContext) ConsumeEnterpriseFlow() (OAuthFlow, error) {
	q := c.Request.URL.Query()
	if len(q["state"]) > 1 || len(q["code"]) > 1 || len(q["error"]) > 1 || len(q["iss"]) > 1 {
		return OAuthFlow{}, validationError("Duplicate OAuth callback field")
	}
	return c.consumeEnterpriseFlow(q.Get("state"), false)
}

// ConsumeEnterprisePostFlow consumes the RelayState received in the form body.
func (c *EndpointContext) ConsumeEnterprisePostFlow(state string) (OAuthFlow, error) {
	return c.consumeEnterpriseFlow(state, true)
}
func invalidEnterpriseState() *APIError {
	return &APIError{Status: 400, Code: "INVALID_OAUTH_STATE", Message: "Invalid or expired enterprise sign-in state"}
}
func (c *EndpointContext) consumeEnterpriseFlow(state string, form bool) (OAuthFlow, error) {
	a := c.Auth
	bad := func(code string) error { return &stateFailure{code, "Invalid or expired enterprise sign-in state"} }
	if state == "" {
		return OAuthFlow{}, bad("state_not_found")
	}
	// The flow returns to the host it started on: BaseURL, or with
	// DynamicBaseURL the host this request resolved to.
	own, err := a.origin(c.Request.Context())
	if err != nil {
		return OAuthFlow{}, err
	}
	base, _ := url.Parse(own)
	cookie, e := c.Request.Cookie(a.enterpriseStateCookie(form, "", 0).Name)
	if (a.dynamic == nil && httporigin.Canonical(&url.URL{Scheme: base.Scheme, Host: c.Request.Host}) != httporigin.Canonical(base)) || e != nil || len(state) > 128 {
		return OAuthFlow{}, bad("state_mismatch")
	}
	namespace := "sso:" + c.Request.URL.EscapedPath()
	binding := func(browser string) string {
		if form || strings.HasPrefix(browser, "guest-") {
			return digest(browser + "\x00" + namespace + "\x00")
		}
		return a.oauthBinding(browser, namespace, c.Request)
	}
	name := "sso_state"
	if form {
		name = "saml_state"
	}
	f, e := a.takeOAuthFlow(c.Request.Context(), name, cookie.Value, state, binding, a.now().UTC())
	var failure *stateFailure
	if errors.As(e, &failure) {
		return OAuthFlow{}, bad(failure.code)
	}
	if e != nil {
		return OAuthFlow{}, e
	}
	c.ResponseHeader.Add("Set-Cookie", a.enterpriseStateCookie(form, "", -1).String())
	original, e := url.Parse(f.RedirectURI)
	if e != nil || f.ProviderReference == "" || httporigin.Canonical(original) != httporigin.Canonical(base) || original.EscapedPath() != c.Request.URL.EscapedPath() {
		return OAuthFlow{}, bad("state_mismatch")
	}
	if f.AnonymousSessionProof != "" {
		guest, err := a.openRecord("guest-oauth:"+f.State, f.AnonymousSessionProof)
		current := a.cookieToken(c.Request.Header)
		if err != nil || a.anonymous == nil || current != "" && current != string(guest) {
			return OAuthFlow{}, bad("state_mismatch")
		}
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), anonymousSourceKey{}, string(guest)))
	}
	if !form && f.IssuerLoginQuery != "" {
		resume, e := a.loginContinuation("/sign-in/sso", c.Request, wireBody{"oauth_query": f.IssuerLoginQuery}, c.ResponseHeader)
		if e != nil {
			return OAuthFlow{}, e
		}
		if resume == nil {
			return OAuthFlow{}, &OAuthError{Status: 400, Code: "invalid_request", Description: "issuer login is unavailable"}
		}
		c.Request = withEnterpriseIssuerLogin(c.Request, a, f.IssuerLoginQuery, resume)
	}
	return f, nil
}

// CompleteEnterpriseFlow applies the host's account and token policy and emits
// the usual session cookies only after the store's transaction has committed.
// method is "sso-oidc" or "sso-saml", as ValidateUserInfo sees it. With
// The completion receives the profile's prepared user fields in
// OAuthLoginOptions.ProfileFields. With
// ValidateUserInfo set, complete must follow the LoginPlan protocol, as the
// SQL store's sign-in methods do; a completion that commits in the dry run
// is refused, though a user it already stored stays.
func (c EndpointContext) CompleteEnterpriseFlow(f OAuthFlow, method string, p OAuthProfile, tokens OAuthTokens, disableSignup bool, complete OAuthCompletion) (any, error) {
	return c.CompleteEnterpriseFlowWith(f, method, p, tokens, EnterpriseCompletion{DisableSignUp: disableSignup}, complete)
}

// ValidEnterpriseProfile reports whether a provider profile has a usable
// subject and email; CompleteEnterpriseFlow refuses one that does not.
func ValidEnterpriseProfile(p OAuthProfile) bool { return validSocialProfile(p) }

// EnterpriseCompletion adjusts how CompleteEnterpriseFlowWith signs a
// provider identity in.
type EnterpriseCompletion struct {
	// DisableSignUp refuses to create an account.
	DisableSignUp bool
	// OverrideUserInfo writes the provider's email, name, image and writable
	// AdditionalFields to a returning owner, as OverrideUserInfoOnSignIn
	// does for a social provider. A changed email is stored unverified
	// unless the profile verifies it.
	OverrideUserInfo bool
	// Committed runs once the store has committed and the after hooks have
	// run, before any cookie is set and outside any transaction; created
	// reports whether the sign-in created the user. An error removes the
	// session the sign-in would have issued and is returned; a user it
	// created stays.
	Committed func(ctx context.Context, u User, created bool) error
}

// CompleteEnterpriseFlowWith is CompleteEnterpriseFlow with options.
func (c EndpointContext) CompleteEnterpriseFlowWith(f OAuthFlow, method string, p OAuthProfile, tokens OAuthTokens, o EnterpriseCompletion, complete OAuthCompletion) (any, error) {
	if !validSocialProfile(p) || complete == nil {
		return nil, validationError("Invalid enterprise identity")
	}
	if _, plans := c.Auth.opts.Store.(LoginPlanner); !plans && c.Auth.opts.ValidateUserInfo != nil {
		// The gate runs between a dry run and the real sign-in.
		return nil, &userInfoRejection{&APIError{403, "validation_failed", "User validation failed"}}
	}
	login, _ := c.Request.Context().Value(enterpriseIssuerLoginKey{c.Auth}).(enterpriseIssuerLogin)
	if f.IssuerLoginQuery != "" && (login.query != f.IssuerLoginQuery || login.resume == nil) {
		return nil, invalidEnterpriseState()
	}
	// The gate, the link copy and the store all see the fitted fields.
	p.AdditionalFields = c.Auth.fitEnterpriseFields(p.AdditionalFields)
	options := OAuthLoginOptions{DisableSignUp: o.DisableSignUp, ProfileFields: c.Auth.enterpriseProfileFields(p, o.OverrideUserInfo)}
	result, created, err := c.Auth.completeProfileWith(c.Request.Context(), c.Request, method, f.Provider, p, tokens, options, complete)
	if err != nil {
		return nil, err
	}
	if o.Committed != nil {
		if err = o.Committed(c.Request.Context(), result.User, created); err != nil {
			return nil, c.Auth.discardUnpublishedSession(c.Request.Context(), result.Token, err)
		}
	}
	var next any = login
	if f.IssuerLoginQuery == "" {
		target := f.CallbackURL
		if created && f.NewUserCallbackURL != "" {
			target = f.NewUserCallbackURL
		}
		if target != "" && !c.Auth.trustedURL(c.Request.Context(), target, true) {
			// The provider's callback request no longer trusts the stored
			// target, as with a social sign-in.
			target, _ = c.Auth.origin(c.Request.Context())
		}
		next, err = c.Redirect(target)
		if err != nil {
			return nil, c.Auth.discardUnpublishedSession(c.Request.Context(), result.Token, err)
		}
	}
	if err = c.Auth.addSessionCookieHeaders(c.ResponseHeader, c.Request, result.Token, true); err != nil {
		return nil, c.Auth.discardUnpublishedSession(c.Request.Context(), result.Token, err)
	}
	c.Auth.setAccountCookie(c.ResponseHeader, c.Request, result.User.ID, f.Provider, p.Subject)
	return next, nil
}
