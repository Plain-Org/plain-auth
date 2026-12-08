package oauthprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	auth "github.com/Plain-Org/plain-auth"
)

// ClientCreation is the server-only input to ClientManager.CreateClient. The
// settings after RegistrationMetadata are only for an administrator to choose.
type ClientCreation struct {
	RegistrationMetadata
	SkipConsent             *bool
	EnableEndSession        *bool
	RequirePKCE             *bool
	ClientCredentialsScopes []string
	// Metadata is stored as the client's metadata object; names the
	// provider reserves are dropped.
	Metadata map[string]json.RawMessage
}

// AdministrativeClient is the server-only view of a created client: the
// registration response plus the settings only an administrator can choose.
type AdministrativeClient struct {
	RegisteredClient
	SkipConsent, EnableEndSession *bool
	ClientCredentialsScopes       []string
	// Metadata is the client's stored metadata object.
	Metadata map[string]json.RawMessage
}

// MarshalJSON always writes client_credentials_scopes and spreads the
// metadata object under the registration fields, as another runtime's
// administrative response does.
func (c AdministrativeClient) MarshalJSON() ([]byte, error) {
	raw, err := json.Marshal(c.RegisteredClient)
	if err != nil {
		return nil, err
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	for name, value := range c.Metadata {
		if _, taken := body[name]; !taken && clientExtension(name) {
			body[name] = value
		}
	}
	scopes := c.ClientCredentialsScopes
	if scopes == nil {
		scopes = []string{}
	}
	for name, value := range map[string]any{"client_credentials_scopes": scopes, "skip_consent": c.SkipConsent, "enable_end_session": c.EnableEndSession} {
		if name != "client_credentials_scopes" && value.(*bool) == nil {
			continue
		}
		if body[name], err = json.Marshal(value); err != nil {
			return nil, err
		}
	}
	return json.Marshal(body)
}

// WithResources returns a copy whose CreateClient may link requested
// resources: r checks the link privilege for each one and seeds its
// configured resources first.
func (m *ClientManager) WithResources(r *ResourceManager) *ClientManager {
	copy := *m
	copy.resources = r
	return &copy
}

// CreateClient creates a client with administrator settings for the
// signed-in owner of headers, as another runtime's adminCreateOAuthClient
// does. It has no HTTP route. The create privilege decides, MayCreate is
// not asked, and assigning machine scopes or linking requested resources
// needs its own approval.
func (m *ClientManager) CreateClient(ctx context.Context, headers http.Header, in ClientCreation) (AdministrativeClient, error) {
	// The input is checked first, every issue at once, as another runtime's
	// body schema checks it before the session.
	input, err := jsonBody(in.RegistrationMetadata)
	if err != nil {
		return AdministrativeClient{}, err
	}
	_, scopeErr := normalizeScopeField("body.client_credentials_scopes", in.ClientCredentialsScopes)
	extra := append(issuesOf(scopeErr), issuesOf(resourceInputIssues(in.Resources))...)
	issues := clientBodyIssues(input, "body.", true, extra...)
	// The administrator schema also lists subject_type, after the DPoP flag.
	if v, ok := input["subject_type"]; ok && v != "public" && v != "pairwise" {
		issues = append(issues, `[body.subject_type] Invalid option: expected one of "public"|"pairwise"`)
	}
	if err := clientBodyError(issues); err != nil {
		return AdministrativeClient{}, err
	}
	session, err := m.auth.GetSession(ctx, headers)
	if err != nil {
		return AdministrativeClient{}, err
	}
	if session == nil {
		return AdministrativeClient{}, auth.StatusOnlyError(http.StatusUnauthorized)
	}
	if err := session.Session.RequireOwner(); err != nil {
		return AdministrativeClient{}, err
	}
	access := RegistrationAccess{SessionResult: *session, Headers: headers.Clone()}
	if err := m.opts.allowClient(ctx, access, "create", ""); err != nil {
		return AdministrativeClient{}, err
	}
	reference, err := m.opts.activeClientReference(ctx, access)
	if err != nil {
		return AdministrativeClient{}, err
	}
	owner := ""
	if reference == "" {
		owner = session.User.ID
	}
	// The Go input passes the same shape checks as an HTTP body.
	raw, err := json.Marshal(in.RegistrationMetadata)
	if err != nil {
		return AdministrativeClient{}, err
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return AdministrativeClient{}, err
	}
	md, err := readRegistration(body)
	if err != nil {
		return AdministrativeClient{}, err
	}
	requested := distinct(md.Resources)
	if err := m.opts.prepareMetadata(ctx, m.auth, &md, managedClient); err != nil {
		return AdministrativeClient{}, err
	}
	scopes, err := m.opts.machineScopes("body.client_credentials_scopes", in.ClientCredentialsScopes, md)
	if err != nil {
		return AdministrativeClient{}, err
	}
	if len(scopes) > 0 {
		if err := m.opts.allowClient(ctx, access, "configure-client-credentials-scopes", ""); err != nil {
			return AdministrativeClient{}, err
		}
	}
	// Requested resources need the resource manager's link privilege;
	// default resources need none.
	if len(requested) > 0 {
		if m.resources == nil {
			return AdministrativeClient{}, errors.New("oauthprovider: linking resources at client creation requires ClientManager.WithResources")
		}
		for _, id := range requested {
			if err := m.resources.authorize(ctx, headers, "link", id); err != nil {
				return AdministrativeClient{}, err
			}
		}
	}
	extensions := map[string]json.RawMessage{}
	for name, value := range in.Metadata {
		if clientExtension(name) {
			extensions[name] = value
		}
	}
	if len(extensions) == 0 {
		extensions = nil
	}
	store, ok := m.store.(RegistrationStore)
	if !ok {
		return AdministrativeClient{}, errors.New("oauthprovider: client creation requires a RegistrationStore")
	}
	var clientScopes []string
	if md.Scope != "" {
		clientScopes = strings.Fields(md.Scope)
	}
	row := ClientRegistrationRecord{UserID: owner, ReferenceID: reference, Scopes: clientScopes, Metadata: md, RequirePKCE: in.RequirePKCE,
		SkipConsent: in.SkipConsent, EnableEndSession: in.EnableEndSession, ClientCredentialsScopes: scopes, Extensions: extensions}
	created, err := m.opts.storeClient(ctx, m.auth, store, row, false)
	if err != nil {
		return AdministrativeClient{}, err
	}
	return AdministrativeClient{RegisteredClient: created, SkipConsent: in.SkipConsent, EnableEndSession: in.EnableEndSession, ClientCredentialsScopes: scopes, Metadata: extensions}, nil
}

// machineScopes normalizes requested client_credentials scopes and checks
// them against the client's grants, authentication method and the
// issuer's scopes, as another runtime's validateClientCredentialsScopes does.
func (opts Options) machineScopes(field string, requested []string, md RegistrationMetadata) ([]string, error) {
	scopes, err := normalizeScopeField(field, requested)
	if err != nil || len(scopes) == 0 {
		return scopes, err
	}
	if !slices.Contains(md.GrantTypes, "client_credentials") {
		return nil, metadataProblem("client_credentials_scopes requires the client_credentials grant")
	}
	if md.TokenEndpointAuthMethod == "none" {
		return nil, metadataProblem("public clients cannot be assigned client_credentials scopes")
	}
	var invalid []string
	for _, scope := range scopes {
		if userDelegatedScope(scope) || !slices.Contains(opts.Scopes, scope) {
			invalid = append(invalid, scope)
		}
	}
	if len(invalid) > 0 {
		return nil, registrationProblem(400, "invalid_scope", "The following client_credentials scopes are invalid: "+strings.Join(invalid, ", "))
	}
	return scopes, nil
}

// ClientAdminUpdate is the server-only input to ClientManager.UpdateClient.
// Fields replaces owner-editable registration fields by wire name, as
// /oauth2/update-client reads them; a nil setting below keeps the stored
// value, and an empty Metadata keeps the stored metadata object.
type ClientAdminUpdate struct {
	Fields                                                         map[string]any
	SkipConsent, EnableEndSession, Disabled, DPoPBoundAccessTokens *bool
	ClientCredentialsScopes                                        []string
	Metadata                                                       map[string]json.RawMessage
}

func (u ClientAdminUpdate) settingsOnly() bool {
	return len(u.Fields) == 0 && u.SkipConsent == nil && u.EnableEndSession == nil && u.Disabled == nil && u.DPoPBoundAccessTokens == nil && len(u.Metadata) == 0
}

// UpdateClient changes a client with administrator settings, as another
// runtime's adminUpdateOAuthClient does, as a Go method. An update that sets
// only ClientCredentialsScopes may target another owner's client, as
// SetClientCredentialsScopes does; any other update needs ownership.
func (m *ClientManager) UpdateClient(ctx context.Context, headers http.Header, id string, in ClientAdminUpdate) (AdministrativeClient, error) {
	// The fields are checked first, every issue at once, as another
	// runtime's body schema checks them before the session.
	fields, err := jsonBody(in.Fields)
	if err != nil {
		return AdministrativeClient{}, err
	}
	var extra []string
	if in.ClientCredentialsScopes != nil {
		_, scopeErr := normalizeScopeField("body.update.client_credentials_scopes", in.ClientCredentialsScopes)
		extra = issuesOf(scopeErr)
	}
	if err := clientBodyError(clientBodyIssues(fields, "body.update.", false, extra...)); err != nil {
		return AdministrativeClient{}, err
	}
	if in.settingsOnly() && in.ClientCredentialsScopes != nil {
		scopes, err := m.SetClientCredentialsScopes(ctx, headers, id, in.ClientCredentialsScopes)
		if err != nil {
			return AdministrativeClient{}, err
		}
		if ctx, err = m.opts.discoverClient(ctx, m.auth, m.store, headers, id); err != nil {
			return AdministrativeClient{}, err
		}
		current, err := m.store.LookupOAuthClient(ctx, id)
		if err != nil {
			return AdministrativeClient{}, scopeManagementError(err)
		}
		view := administrativeView(current)
		view.ClientCredentialsScopes = scopes
		return view, nil
	}
	session, err := m.auth.GetSession(ctx, headers)
	if err != nil {
		return AdministrativeClient{}, err
	}
	if session == nil {
		return AdministrativeClient{}, auth.StatusOnlyError(http.StatusUnauthorized)
	}
	if err := session.Session.RequireOwner(); err != nil {
		return AdministrativeClient{}, err
	}
	access := RegistrationAccess{SessionResult: *session, Headers: headers.Clone()}
	if err := m.opts.allowClient(ctx, access, "update", id); err != nil {
		return AdministrativeClient{}, err
	}
	if slices.Contains(m.opts.ImmutableClientIDs, id) {
		return AdministrativeClient{}, registrationProblem(400, "invalid_client", "trusted clients must be updated manually")
	}
	store, ok := m.store.(ClientUpdateStore)
	if !ok {
		return AdministrativeClient{}, errors.New("oauthprovider: client updates require a ClientUpdateStore")
	}
	if ctx, err = m.opts.discoverClient(ctx, m.auth, m.store, headers, id); err != nil {
		return AdministrativeClient{}, err
	}
	current, err := m.store.LookupOAuthClient(ctx, id)
	if err != nil {
		return AdministrativeClient{}, scopeManagementError(err)
	}
	owned, err := m.opts.ownsClient(ctx, access, current)
	if err != nil {
		return AdministrativeClient{}, err
	}
	if !owned {
		return AdministrativeClient{}, auth.StatusOnlyError(http.StatusUnauthorized)
	}
	// An update naming nothing answers with the stored client, unvalidated
	// and unwritten, as another runtime's does.
	if in.settingsOnly() && in.ClientCredentialsScopes == nil {
		return administrativeView(current), nil
	}
	patch := map[string]any{}
	for _, name := range ownerUpdateFields {
		if value, present := in.Fields[name]; present {
			patch[name] = value
		}
	}
	if _, err := readRegistration(patch); err != nil {
		return AdministrativeClient{}, err
	}
	change, err := m.opts.clientChange(ctx, m.auth, current, patch)
	if err != nil {
		return AdministrativeClient{}, err
	}
	change.SkipConsent, change.EnableEndSession, change.Disabled, change.DPoPBoundAccessTokens = in.SkipConsent, in.EnableEndSession, in.Disabled, in.DPoPBoundAccessTokens
	for name, value := range in.Metadata {
		if clientExtension(name) {
			if change.Extensions == nil {
				change.Extensions = map[string]json.RawMessage{}
			}
			change.Extensions[name] = value
		}
	}
	// Requested machine scopes are checked against the merged client, so a
	// client left without the grant refuses them instead of dropping them.
	if in.ClientCredentialsScopes != nil {
		scopes, err := m.opts.machineScopes("body.update.client_credentials_scopes", in.ClientCredentialsScopes, change.Metadata)
		if err != nil {
			return AdministrativeClient{}, err
		}
		if len(scopes) > 0 {
			if err := m.opts.allowClient(ctx, access, "configure-client-credentials-scopes", id); err != nil {
				return AdministrativeClient{}, err
			}
		}
		if !change.ClearMachineScopes {
			change.MachineScopes = scopes
		}
	}
	updated, err := applyClientChange(ctx, store, change)
	if err != nil {
		return AdministrativeClient{}, err
	}
	return administrativeView(updated), nil
}

// administrativeView presents a stored client as an administrative
// response.
func administrativeView(c ClientDetails) AdministrativeClient {
	return AdministrativeClient{RegisteredClient: registeredView(c), SkipConsent: c.SkipConsent, EnableEndSession: c.EnableEndSession,
		ClientCredentialsScopes: c.ClientCredentialsScopes, Metadata: c.Extensions}
}

// registeredView presents stored client details in the registration
// response shape, without a secret.
func registeredView(c ClientDetails) RegisteredClient {
	raw, _ := json.Marshal(c) // ClientDetails always encodes.
	var r RegisteredClient
	_ = json.Unmarshal(raw, &r)
	// A stored client without a scope list leaves scope out, as another
	// runtime's stored-client view does.
	r.managed = c.Scope == nil
	return r
}

// resourceInputIssues checks requested resource identifiers as another
// runtime's adminCreateOAuthClient body schema does, before anything else:
// each must be an absolute URI without a fragment or a script scheme.
func resourceInputIssues(resources []string) error {
	var issues []string
	for i, id := range resources {
		prefix := fmt.Sprintf("[body.resources.%d] ", i)
		u, err := url.Parse(id)
		switch {
		case err != nil || !u.IsAbs():
			issues = append(issues, prefix+"resource must be an absolute URI")
		case strings.Contains(id, "#"):
			issues = append(issues, prefix+"resource must not contain a fragment")
		case slices.Contains([]string{"javascript", "data", "vbscript"}, strings.ToLower(u.Scheme)):
			issues = append(issues, prefix+"resource cannot use javascript:, data:, or vbscript: scheme")
		}
	}
	if len(issues) > 0 {
		return &auth.APIError{Status: 400, Code: "VALIDATION_ERROR", Message: strings.Join(issues, "; ")}
	}
	return nil
}
