package plainauth

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

// HTMLPage is trusted HTML returned by an endpoint. Escape all dynamic text before constructing it.
type HTMLPage string

// HTMLError answers an endpoint call with a trusted page and an error
// status, such as the page a browser shows for a refused request. Headers
// the endpoint set, such as a Content-Security-Policy, are kept.
type HTMLError struct {
	Status int
	Page   HTMLPage
}

func (e *HTMLError) Error() string { return http.StatusText(e.Status) }

// XMLDocument is an XML representation encoded by a trusted plugin, served
// with a sandboxing Content-Security-Policy.
type XMLDocument []byte

// HTTPRoute describes one registered, enabled HTTP operation. OpenAPI is a private copy for the caller.
type HTTPRoute struct {
	Method, Path, Plugin string
	RawBody              bool
	// SuccessStatus is the endpoint's declared success status. Zero defaults to 200.
	SuccessStatus int
	OpenAPI       json.RawMessage
}

// HTTPField describes the public input and output permissions of a configured scalar.
type HTTPField struct {
	Type                         SessionFieldType
	Required, Writable, Returned bool
}

// HTTPSessionField describes a configured session field.
type HTTPSessionField = HTTPField

func describeFields(fields map[string]SessionField) map[string]HTTPField {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]HTTPField)
	for name, field := range fields {
		if !field.Hidden || !field.ServerOnly {
			out[name] = HTTPField{Type: field.Type, Required: field.Required, Writable: !field.ServerOnly, Returned: !field.Hidden}
		}
	}
	return out
}

// HTTPDescription describes public settings used to document the handler.
type HTTPDescription struct {
	SessionFields              map[string]HTTPSessionField
	UserFields                 map[string]HTTPField
	OrganizationRoleFields     map[string]HTTPField
	RoleFieldsRequiredOnCreate bool
	// OrganizationModelFields describes the fields of organizations,
	// members, invitations and teams, keyed by model.
	OrganizationModelFields map[string]map[string]HTTPField
	// RequiredUserInputs lists writable fields that have no registration default.
	RequiredUserInputs                      []string
	EmailOTPRegistration, PhoneRegistration bool
	// OAuthLoginContinuation indicates that a host can resume a signed issuer login.
	OAuthLoginContinuation bool
	// OAuthSelectionContinuation indicates that organization and team selection can resume a signed post-login request.
	OAuthSelectionContinuation bool

	ServerURL, SessionCookie string
	// OAuthProxyStateCookie binds a preview return to the initiating browser.
	OAuthProxyStateCookie string
	// SSOStateCookie is the browser binding cookie for installed enterprise OIDC callbacks.
	SSOStateCookie string
	// SAMLStateCookie is set when the SP-initiated SAML form handler is installed.
	SAMLStateCookie          string
	SAMLLogoutCookie         string
	Routes                   []HTTPRoute
	Providers                []string
	MinPassword, MaxPassword int
	DisplayUsername          bool
	CustomSession            bool
}

// DescribeHTTP lists the effective routes, including option-dependent core and plugin routes.
// The server URL is derived from configuration and never trusts an incoming Host header.
func (a *Auth) DescribeHTTP() HTTPDescription {
	o := a.opts
	d := HTTPDescription{ServerURL: strings.TrimRight(o.BaseURL, "/") + o.BasePath, SessionCookie: a.cookieName(),
		MinPassword: o.MinPasswordLength, MaxPassword: o.MaxPasswordLength, CustomSession: a.sessionResponse != nil,
		DisplayUsername: a.username != nil && !a.username.DisableDisplay}
	d.SessionFields = describeFields(o.SessionAdditionalFields)
	d.UserFields = describeFields(o.UserAdditionalFields)
	for _, plugin := range o.Plugins {
		if plugin.ID != "organization" {
			continue
		}
		d.OrganizationRoleFields = describeFields(plugin.OrganizationRoleFields)
		for model, fields := range plugin.OrganizationModelFields {
			if described := describeFields(fields); described != nil {
				if d.OrganizationModelFields == nil {
					d.OrganizationModelFields = make(map[string]map[string]HTTPField)
				}
				d.OrganizationModelFields[model] = described
			}
		}
		for _, field := range plugin.OrganizationRoleFields {
			if field.Required && !field.ServerOnly && field.Default == nil {
				d.RoleFieldsRequiredOnCreate = true
			}
		}
	}
	for name, field := range o.UserAdditionalFields {
		if field.Required && !field.ServerOnly && field.Default == nil {
			d.RequiredUserInputs = append(d.RequiredUserInputs, name)
		}
	}
	slices.Sort(d.RequiredUserInputs)
	d.EmailOTPRegistration = a.emailOTP != nil && !a.emailOTP.DisableSignUp
	d.OAuthLoginContinuation = a.prepareOAuthLogin != nil
	d.OAuthSelectionContinuation = a.prepareOAuthSelection != nil
	d.PhoneRegistration = a.phoneNumber != nil && a.phoneNumber.SignUpOnVerification != nil && !o.DisableSignUp
	if a.HasPlugin("sso") {
		d.SSOStateCookie = a.prefixedCookieName("sso_state")
		if ep, ok := a.plugins[endpointKey{http.MethodGet, "/sso/saml2/sp/slo/:providerId"}]; ok && ep.pluginID == "sso" {
			d.SAMLLogoutCookie = a.prefixedCookieName("saml_logout")
		}
		if ep, ok := a.plugins[endpointKey{http.MethodPost, "/sso/saml2/sp/acs/:providerId"}]; ok && ep.pluginID == "sso" {
			d.SAMLStateCookie = a.prefixedCookieName("saml_state")
		}
	}
	for name := range o.SocialProviders {
		d.Providers = append(d.Providers, name)
	}
	slices.Sort(d.Providers)
	for route, method := range coreMethods {
		switch route {
		case "/sign-in/email", "/sign-up/email":
			if !o.EmailAndPassword || route == "/sign-up/email" && o.DisableSignUp {
				continue
			}
		case "/change-email":
			if !o.ChangeEmailEnabled {
				continue
			}
		case "/delete-user", "/delete-user/callback":
			if !o.DeleteUserEnabled {
				continue
			}
		case "/request-password-reset":
			if o.SendResetPassword == nil {
				continue
			}
		case "/send-verification-email":
			if o.SendVerificationEmail == nil {
				continue
			}
		case "/get-access-token", "/refresh-token", "/account-info":
			if len(d.Providers) == 0 {
				continue
			}
		}
		d.Routes = append(d.Routes, HTTPRoute{Method: method, Path: route})
	}
	if o.DeferSessionRefresh && a.sessionResponse == nil {
		d.Routes = append(d.Routes, HTTPRoute{Method: http.MethodPost, Path: "/get-session"})
	}
	if len(d.Providers) != 0 {
		d.Routes = append(d.Routes, HTTPRoute{Method: "POST", Path: "/sign-in/social"}, HTTPRoute{Method: "POST", Path: "/link-social"},
			HTTPRoute{Method: "GET", Path: "/callback/:id"}, HTTPRoute{Method: "POST", Path: "/callback/:id"})
	}
	if a.oauthProxy != nil {
		d.OAuthProxyStateCookie = a.oauthCookie("oauth_state", "", 0).Name
		for _, path := range []string{"/callback/:id/oauth-proxy", "/oauth-proxy-callback"} {
			d.Routes = append(d.Routes, HTTPRoute{Method: http.MethodGet, Path: path, Plugin: "oauth-proxy", SuccessStatus: http.StatusFound})
		}
	}
	for _, ep := range a.plugins {
		switch ep.Path {
		case "/email-otp/change-email", "/email-otp/request-email-change":
			if a.emailOTP != nil && !a.emailOTP.ChangeEmail.Enabled {
				continue
			}
		case "/two-factor/verify-otp", "/two-factor/send-otp":
			if a.factorOptions != nil && a.factorOptions.OTP.Send == nil {
				continue
			}
		case "/two-factor/verify-totp", "/two-factor/get-totp-uri":
			if a.factorOptions != nil && a.factorOptions.TOTP.Disabled {
				continue
			}
		}
		d.Routes = append(d.Routes, HTTPRoute{Method: ep.Method, Path: ep.Path, Plugin: ep.pluginID, RawBody: ep.RawBody, SuccessStatus: ep.SuccessStatus, OpenAPI: slices.Clone(ep.OpenAPI)})
	}
	if len(a.disabledPaths) > 0 {
		d.Routes = slices.DeleteFunc(d.Routes, func(r HTTPRoute) bool {
			_, disabled := a.disabledPaths[r.Path]
			return disabled
		})
	}
	slices.SortFunc(d.Routes, func(x, y HTTPRoute) int {
		if x.Path == y.Path {
			return strings.Compare(x.Method, y.Method)
		}
		return strings.Compare(x.Path, y.Path)
	})
	return d
}
