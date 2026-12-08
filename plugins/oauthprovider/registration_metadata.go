package oauthprovider

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/internal/publicnet"
	"golang.org/x/net/idna"
)

// Only exact wire field names cross this boundary. Server-assigned fields and
// unknown metadata cannot set a client's credentials, ownership or privileges.
func readRegistration(body map[string]any) (RegistrationMetadata, error) {
	return readRegistrationFields(body, false)
}

// readRegistrationFields applies the registration request rules. A metadata
// document may carry skip_consent as an ordinary member, which the caller
// keeps or refuses; a registration request may not.
func readRegistrationFields(body map[string]any, document bool) (RegistrationMetadata, error) {
	var m RegistrationMetadata
	value := reflect.ValueOf(&m).Elem()
	for i := 0; i < value.NumField(); i++ {
		name, _, _ := strings.Cut(value.Type().Field(i).Tag.Get("json"), ",")
		input, ok := body[name]
		if !ok {
			continue
		}
		// A list of strings refuses any other item here; jwks keeps its raw
		// JSON for the key set checks below.
		raw, err := json.Marshal(input)
		if err != nil || input == nil || json.Unmarshal(raw, value.Field(i).Addr().Interface()) != nil {
			return m, fieldProblem(name, "invalid value for "+name)
		}
	}
	if _, ok := body["skip_consent"]; ok && !document {
		return m, metadataProblem("skip_consent cannot be set during dynamic client registration")
	}
	if m.Name != nil && strings.TrimSpace(*m.Name) == "" {
		return m, metadataProblem("client_name cannot be empty")
	}
	if _, ok := body["token_endpoint_auth_method"]; ok {
		m.TokenEndpointAuthMethod = strings.TrimSpace(m.TokenEndpointAuthMethod)
		if m.TokenEndpointAuthMethod == "" {
			return m, metadataProblem("token_endpoint_auth_method must not be empty")
		}
	}
	if _, ok := body["application_type"]; ok && m.ApplicationType != "native" && m.ApplicationType != "web" {
		return m, metadataProblem("application_type must be web or native")
	}
	if _, ok := body["subject_type"]; ok && m.SubjectType != "public" && m.SubjectType != "pairwise" {
		return m, metadataProblem("subject_type must be public or pairwise")
	}
	for _, field := range []struct {
		name string
		list []string
	}{{"redirect_uris", m.RedirectURIs}, {"post_logout_redirect_uris", m.PostLogoutRedirectURIs}, {"contacts", m.Contacts}, {"grant_types", m.GrantTypes}} {
		if field.list != nil && len(field.list) == 0 {
			return m, fieldProblem(field.name, field.name+" must contain at least one value")
		}
		for i, item := range field.list {
			switch field.name {
			case "grant_types":
				field.list[i] = strings.TrimSpace(item)
			case "redirect_uris", "post_logout_redirect_uris":
				// Credentials and fragments are refused on both lists, as in
				// another runtime.
				if _, err := redirectURL(item); err != nil {
					return m, err
				}
			}
			if field.list[i] == "" {
				return m, fieldProblem(field.name, field.name+" must contain nonempty values")
			}
		}
	}
	for _, response := range m.ResponseTypes {
		if response != "code" {
			return m, metadataProblem("unsupported response_type " + response)
		}
	}
	for _, resource := range m.Resources {
		if !ValidResourceIdentifier(resource) {
			return m, registrationProblem(400, "invalid_target", "invalid resource identifier")
		}
	}
	if m.JWKS != nil {
		var set struct {
			Keys []map[string]any `json:"keys"`
		}
		if err := json.Unmarshal(m.JWKS, &set); err != nil || len(set.Keys) == 0 {
			return m, metadataProblem("jwks must be an RFC 7517 JWK Set object with a non-empty keys array")
		}
		// Keep the exact JSON numbers and custom public members of each key.
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(m.JWKS, &fields); err != nil || fields["keys"] == nil {
			return m, metadataProblem("jwks must have a keys member")
		}
		m.JWKS, _ = json.Marshal(map[string]json.RawMessage{"keys": fields["keys"]})
	}
	return m, nil
}

func fieldProblem(key, msg string) error {
	switch key {
	case "redirect_uris", "post_logout_redirect_uris":
		return registrationProblem(400, "invalid_redirect_uri", msg)
	case "resources":
		return registrationProblem(400, "invalid_target", msg)
	case "software_statement":
		return registrationProblem(400, "invalid_software_statement", msg)
	default:
		return metadataProblem(msg)
	}
}

// registrationKind says who is creating a client: an open or an
// authenticated dynamic registration, or a signed-in owner through
// /oauth2/create-client.
type registrationKind int

const (
	openRegistration registrationKind = iota
	authenticatedRegistration
	managedClient
	// metadataDocument is a client a client discovery publishes. Its
	// jwks_uri origin rule runs in registerMetadataDocument.
	metadataDocument
)

func (o Options) prepareMetadata(ctx context.Context, host *auth.Auth, m *RegistrationMetadata, kind registrationKind) error {
	r := o.Registration
	authorized := kind != openRegistration
	if m.GrantTypes == nil {
		m.GrantTypes = []string{"authorization_code"}
	} else if kind == metadataDocument {
		// One document serves every issuer the client uses, so it declares a
		// union: one mutual grant is enough, the whole list is stored and the
		// token endpoint refuses the rest.
		supported := o.supportedGrants()
		if !slices.ContainsFunc(m.GrantTypes, func(v string) bool { return slices.Contains(supported, v) }) {
			return metadataProblem("no mutually supported grant_type among " + strings.Join(m.GrantTypes, ", "))
		}
	} else if kind != managedClient {
		requested := m.GrantTypes
		supported := o.supportedGrants()
		m.GrantTypes = slices.DeleteFunc(slices.Clone(requested), func(v string) bool { return !slices.Contains(supported, v) })
		if len(m.GrantTypes) == 0 {
			return metadataProblem("no mutually supported grant_type among " + strings.Join(requested, ", "))
		}
		if slices.Contains(requested, "authorization_code") && !slices.Contains(m.GrantTypes, "authorization_code") {
			m.ResponseTypes = nil
		}
	}
	if !authorized && slices.Contains(m.GrantTypes, "client_credentials") {
		return metadataProblem("client_credentials grant requires authenticated registration")
	}
	if m.TokenEndpointAuthMethod == "" {
		m.TokenEndpointAuthMethod = "client_secret_basic"
	}
	switch m.TokenEndpointAuthMethod {
	case "none", "client_secret_basic", "client_secret_post", "private_key_jwt":
	default:
		if !slices.Contains(o.extensionAuthMethods(), m.TokenEndpointAuthMethod) {
			return metadataProblem("unsupported token_endpoint_auth_method " + m.TokenEndpointAuthMethod)
		}
	}
	code := slices.Contains(m.GrantTypes, "authorization_code")
	if code && len(m.RedirectURIs) == 0 {
		return fieldProblem("redirect_uris", "Redirect URIs are required for authorization_code and implicit grant types")
	}
	if m.RedirectURIs == nil {
		m.RedirectURIs = []string{}
	}
	if m.ApplicationType == "" && kind != metadataDocument {
		m.ApplicationType = r.DefaultApplicationType
		if kind == managedClient {
			m.ApplicationType = "web"
		}
	}
	if m.ApplicationType == "infer" {
		m.ApplicationType = "web"
		for _, raw := range m.RedirectURIs {
			u, err := redirectURL(raw)
			if err != nil {
				return err
			}
			if u.Scheme != "https" && (u.Scheme != "http" || exactLoopback(u.Hostname())) {
				m.ApplicationType = "native"
				break
			}
		}
	}
	// A document may omit application_type, which stays empty; its redirect
	// URIs then follow the native rule, the union of the web and native forms.
	for _, raw := range m.RedirectURIs {
		if err := r.validateRedirect(raw, m.ApplicationType); err != nil {
			return err
		}
	}
	for _, raw := range m.PostLogoutRedirectURIs {
		if _, err := redirectURL(raw); err != nil {
			return err
		}
		if !r.redirectTransportAllowed(raw, false) {
			return fieldProblem("post_logout_redirect_uris", insecureRedirectMessage+": "+raw)
		}
	}
	// A managed client asks only for grants the issuer supports, checked
	// here as in another runtime; nothing is dropped.
	if kind == managedClient {
		for _, grant := range m.GrantTypes {
			if !slices.Contains(o.supportedGrants(), grant) {
				return metadataProblem("unsupported grant_type " + grant)
			}
		}
	}
	if code && kind != metadataDocument && !slices.Contains(o.GrantTypes, "authorization_code") {
		return metadataProblem("unsupported grant_type authorization_code")
	}
	if m.ResponseTypes == nil && code {
		m.ResponseTypes = []string{"code"}
	}
	if code && !slices.Contains(m.ResponseTypes, "code") {
		return metadataProblem("When 'authorization_code' grant type is used, 'code' response type must be included")
	}
	if !code && slices.Contains(m.ResponseTypes, "code") {
		return metadataProblem("When 'code' response type is used, 'authorization_code' grant type must be included")
	}
	if m.SubjectType == "pairwise" {
		if o.PairwiseSecret == "" {
			return metadataProblem("pairwise subject_type requires server pairwiseSecret configuration")
		}
		var first string
		for i, raw := range m.RedirectURIs {
			u, _ := redirectURL(raw)
			if u.Host != "" && u.Scheme != "http" && u.Scheme != "https" {
				return metadataProblem("pairwise clients cannot use custom-scheme redirect URIs that include a host")
			}
			h, err := pairwiseSector(u.Hostname(), u.Port(), u.Scheme)
			if err != nil {
				return metadataProblem("invalid pairwise redirect URI host")
			}
			if i > 0 && h != first {
				return metadataProblem("pairwise clients with redirect_uris on different hosts require a sector_identifier_uri, which is not yet supported. All redirect_uris must share the same host.")
			}
			first = h
		}
	}
	allowed := r.AllowedScopes
	if kind == managedClient {
		allowed = o.Scopes
	}
	for _, scope := range strings.Split(m.Scope, " ") {
		if scope != "" && !slices.Contains(allowed, scope) {
			return registrationProblem(400, "invalid_scope", "cannot request scope "+scope)
		}
	}
	if m.JWKS != nil && m.JWKSURI != nil {
		return metadataProblem("jwks and jwks_uri are mutually exclusive")
	}
	if m.JWKS != nil {
		if err := ValidatePublicClientJWKS(m.JWKS); err != nil {
			return err
		}
	}
	if m.JWKSURI != nil {
		err := publicServerURI("jwks_uri", *m.JWKSURI, host)
		if err == nil && kind != metadataDocument {
			err = validateServerURI(ctx, "jwks_uri", *m.JWKSURI, host)
		}
		if err != nil {
			return err
		}
	}
	if m.TokenEndpointAuthMethod == "private_key_jwt" && m.JWKS == nil && m.JWKSURI == nil {
		return metadataProblem("private_key_jwt requires either jwks or jwks_uri")
	}
	if m.BackchannelLogoutURI != nil {
		// Logout tokens are signed by the jwt plugin, as in another runtime.
		if host.JWTSigningAlgorithm() == "" {
			return metadataProblem("backchannel_logout_uri requires the jwt plugin (disableJwtPlugin must be false)")
		}
		if err := validateServerURI(ctx, "backchannel_logout_uri", *m.BackchannelLogoutURI, host); err != nil {
			return err
		}
	}
	for _, id := range m.Resources {
		if kind != managedClient && !slices.Contains(r.AllowedResources, id) {
			return registrationProblem(400, "invalid_target", "requested resource "+id+" is not allowed for client registration")
		}
	}
	m.Resources = distinct(slices.Concat(r.DefaultResources, m.Resources))
	// A managed client keeps the scopes it asked for; a dynamic registration
	// takes the registration ceiling.
	if kind != managedClient {
		m.Scope = strings.Join(r.AllowedScopes, " ")
	}
	return nil
}

var reverseDomain = regexp.MustCompile(`(?i)^[a-z](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)

func redirectURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || strings.ContainsAny(raw, "\\ \t\r\n") || ((u.Scheme == "http" || u.Scheme == "https") && u.Hostname() == "") {
		return nil, fieldProblem("redirect_uris", "redirect URI must be an absolute URI: "+raw)
	}
	if u.User != nil || strings.Contains(raw, "#") {
		return nil, fieldProblem("redirect_uris", "redirect URI must not include credentials or a fragment: "+raw)
	}
	if p := u.Port(); p != "" {
		if _, err := strconv.ParseUint(p, 10, 16); err != nil {
			return nil, fieldProblem("redirect_uris", "invalid redirect URI port")
		}
	}
	switch u.Scheme {
	case "data", "javascript", "vbscript":
		return nil, fieldProblem("redirect_uris", "URL cannot use javascript:, data:, or vbscript: scheme")
	}
	return u, nil
}

func exactLoopback(name string) bool {
	return strings.EqualFold(name, "localhost") || name == "127.0.0.1" || name == "::1"
}
func loopback(name string) bool { return publicnet.Loopback(name) }
func (r RegistrationOptions) allowsHTTP(u *url.URL) bool {
	return r.AllowHTTPRedirect != nil && r.AllowHTTPRedirect(u)
}

const insecureRedirectMessage = "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)"

// redirectTransportAllowed applies the HTTPS policy alone, as another
// runtime does at authorize and for post-logout URIs: any scheme but http
// passes, http passes on a loopback host for a client that is not web, and
// otherwise when AllowHTTPRedirect accepts a URL without credentials. A
// native loopback callback with credentials passes here and fails the
// registered match.
func (r RegistrationOptions) redirectTransportAllowed(raw string, web bool) bool {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		return false
	}
	if u.Scheme != "http" {
		return true
	}
	if !web && loopback(u.Hostname()) {
		return true
	}
	return u.User == nil && r.allowsHTTP(u)
}

func (r RegistrationOptions) validateRedirect(raw, app string) error {
	u, err := redirectURL(raw)
	if err != nil {
		return err
	}
	originalName := strings.ToLower(u.Hostname())
	name := originalName
	if name != "" {
		if addr, err := netip.ParseAddr(name); err == nil {
			if addr.Zone() != "" {
				return fieldProblem("redirect_uris", "redirect URI must not have an IPv6 zone")
			}
		} else {
			ascii, err := idna.Lookup.ToASCII(name)
			if err != nil {
				return fieldProblem("redirect_uris", "invalid redirect URI host")
			}
			name = strings.ToLower(ascii)
		}
	}
	if strings.TrimRight(name, ".") == "localhost" && name != "localhost" {
		return fieldProblem("redirect_uris", "redirect URI localhost must not include trailing dots: "+raw)
	}
	if u.Host != "" && ambiguousHost(name) {
		return fieldProblem("redirect_uris", "redirect URI must have an unambiguous host: "+raw)
	}
	local := exactLoopback(name)
	if ip, err := netip.ParseAddr(name); err == nil {
		local = ip.Unmap().IsLoopback()
	}
	if app == "web" {
		if (u.Scheme == "https" && !local) || (u.Scheme == "http" && r.allowsHTTP(u)) {
			return nil
		}
		return fieldProblem("redirect_uris", "web clients require https redirect URIs on non-loopback hosts: "+raw)
	}
	switch u.Scheme {
	case "https":
		if local {
			return fieldProblem("redirect_uris", "native clients must not use https loopback redirect URIs: "+raw)
		}
		return nil
	case "http":
		if exactLoopback(originalName) || (!loopback(name) && r.allowsHTTP(u)) {
			return nil
		}
		return fieldProblem("redirect_uris", "native clients may use http only on the exact loopback hosts localhost, 127.0.0.1, or [::1]: "+raw)
	case "ws", "wss", "file", "ftp", "mailto", "blob", "about", "view-source":
	default:
		if u.Hostname() != "" && strings.HasPrefix(u.EscapedPath(), "/") {
			return nil
		}
		if u.Host == "" && strings.HasPrefix(raw[len(u.Scheme)+1:], "/") && !strings.HasPrefix(raw[len(u.Scheme)+1:], "//") && reverseDomain.MatchString(u.Scheme) {
			return nil
		}
	}
	return fieldProblem("redirect_uris", "invalid native private-use redirect URI: "+raw)
}

// Browsers also interpret noncanonical numeric hosts as IP addresses. Accept
// IP literals only in the unambiguous spelling parsed by netip.
func ambiguousHost(name string) bool { return publicnet.AmbiguousHost(name) }

// validateServerURI also requires a jwks_uri on an exact trusted origin,
// configured or added for the request, as another runtime reads the
// request's trusted origins.
func validateServerURI(ctx context.Context, field, raw string, host *auth.Auth) error {
	if err := publicServerURI(field, raw, host); err != nil {
		return err
	}
	if field == "jwks_uri" && !host.ExplicitlyTrustedOriginFor(ctx, raw) {
		return jwksURIOriginProblem()
	}
	return nil
}

func jwksURIOriginProblem() error {
	return metadataProblem("jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin")
}

// publicServerURI checks that a server URI is an HTTPS URL on a public host.
func publicServerURI(field, raw string, _ *auth.Auth) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.ContainsAny(raw, "\\ \t\r\n") {
		return metadataProblem(field + " must be an absolute URL")
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return metadataProblem(field + " must have a valid port")
		}
	}
	if u.Scheme != "https" {
		return metadataProblem(field + " must use HTTPS")
	}
	if u.User != nil {
		return metadataProblem(field + " must not contain credentials")
	}
	if strings.Contains(raw, "#") {
		return metadataProblem(field + " must not include a fragment component")
	}
	if !publicnet.PublicHost(u.Hostname()) {
		return metadataProblem(field + " must not point to a private or reserved address")
	}
	return nil
}
