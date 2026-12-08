package oauthprovider

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/url"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/internal/publicnet"
)

// ClientDiscovery resolves OAuth clients the provider has not registered,
// such as clients identified by a metadata document URL, as another
// runtime's client discoveries do. ID is stored on each client the discovery
// saves, so later lookups go back to it.
type ClientDiscovery struct {
	ID string
	// Matches reports whether the discovery handles a client ID.
	Matches func(clientID string) bool
	// Resolve returns the client behind an ID, registering its document
	// through req.Register, or nil when the discovery does not know it. The
	// provider reads the client from the store afterwards, so a resolved
	// client must be stored through req.Register.
	Resolve func(ctx context.Context, req DiscoveryRequest) (*DiscoveredClient, error)
	// AllowCrossOriginJWKSURI lets a client's jwks_uri live outside its
	// client ID's origin and the trusted origins. It runs outside any store
	// transaction; false or an error refuses the jwks_uri, and an error is
	// logged.
	AllowCrossOriginJWKSURI func(ctx context.Context, clientID, jwksURI string) (bool, error)
	// Transport fetches resources the discovery's clients publish, such as
	// their jwks_uri; without one their remote keys cannot be read.
	Transport http.RoundTripper
	// JWKSStaleIfError keeps a client's cached keys verifying through
	// transient fetch failures, a 500, 502, 503 or 504 answer, a timeout or a
	// connection failure, up to this long after the last success and at most
	// 24 hours. Any failure but an invalid key set already keeps them for
	// twice the key set's five-minute lifetime.
	JWKSStaleIfError time.Duration
	// Metadata adds fields to the issuer's discovery documents, such as
	// client_id_metadata_document_supported. A later discovery's field wins
	// over an earlier one's; the provider's own fields always win.
	Metadata map[string]any
}

// DiscoveryRequest is what a client discovery resolves. Resolve receives the
// host and the request headers instead of an endpoint context, because
// server code also looks clients up outside a request.
type DiscoveryRequest struct {
	Auth     *auth.Auth
	Header   http.Header
	ClientID string
	// Existing is the stored row the discovery saved before, if any.
	Existing *DiscoveredClient
	// Register validates a document under the provider's registration rules
	// and stores it for the discovery.
	Register func(context.Context, ClientMetadataDocument) (ClientRegistrationResult, error)
}

// ClientRegistrationResult is a stored discovered client, the default
// resources linked to it, and whether the save created it. Document
// registration never issues a secret, so it carries none.
type ClientRegistrationResult struct {
	Client    DiscoveredClient
	Resources []string
	Created   bool
}

// registerMetadataDocument validates a client's metadata document for a
// discovery and stores it, as another runtime's
// registerClientMetadataDocument does. A document cannot name a back-channel
// logout target or a shared secret; it gets the registration scopes and the
// default resources, never its own, and no secret. The jwks_uri origin rule
// runs after the other checks, so the discovery's hook is asked only about
// an otherwise valid document.
func (opts Options) registerMetadataDocument(ctx context.Context, a *auth.Auth, store DiscoveredClientStore, d *ClientDiscovery, clientID string, existing *DiscoveredClient, doc ClientMetadataDocument) (ClientRegistrationResult, error) {
	if existing != nil && existing.DiscoveryID != d.ID {
		return ClientRegistrationResult{}, registrationProblem(400, "invalid_client", "client_id is already owned by a different registration source")
	}
	m := doc.RegistrationMetadata
	if m.BackchannelLogoutURI != nil || m.BackchannelLogoutSessionRequired != nil {
		return ClientRegistrationResult{}, metadataProblem("Client ID Metadata Documents cannot register a back-channel logout target")
	}
	if m.TokenEndpointAuthMethod == "" {
		m.TokenEndpointAuthMethod = "none"
	}
	if m.TokenEndpointAuthMethod != "none" && m.TokenEndpointAuthMethod != "private_key_jwt" {
		return ClientRegistrationResult{}, metadataProblem("Client ID Metadata Document clients cannot use a shared secret")
	}
	m.Resources = nil
	if err := opts.prepareMetadata(ctx, a, &m, metadataDocument); err != nil {
		return ClientRegistrationResult{}, err
	}
	if m.JWKSURI != nil && !a.ExplicitlyTrustedOriginFor(ctx, *m.JWKSURI) && !sameOrigin(clientID, *m.JWKSURI) && !d.allowsJWKSURI(ctx, a, clientID, *m.JWKSURI) {
		return ClientRegistrationResult{}, jwksURIOriginProblem()
	}
	client, created, err := store.SaveDiscoveredClient(ctx, DiscoveredClientRecord{
		ID: rand.Text(), ClientID: clientID, DiscoveryID: d.ID, Metadata: m, Scopes: opts.Registration.AllowedScopes,
		Existing: existing, Now: time.Now().UTC().Truncate(time.Second),
	})
	if err != nil {
		return ClientRegistrationResult{}, err
	}
	return ClientRegistrationResult{Client: client, Resources: m.Resources, Created: created}, nil
}

// checkDiscoveredJWKSURI applies the jwks_uri rule a discovered client
// registered under: HTTPS on a public host, and an explicitly trusted
// origin, the client ID's origin, or one its discovery's
// AllowCrossOriginJWKSURI allows. A client no discovery resolved, or one
// without a jwks_uri, passes.
func (opts Options) checkDiscoveredJWKSURI(ctx context.Context, a *auth.Auth, c ClientDetails) error {
	id := ResolvedDiscovery(ctx, c.ClientID)
	if id == "" || c.JWKSURI == nil {
		return nil
	}
	uri := *c.JWKSURI
	if err := publicServerURI("jwks_uri", uri, a); err != nil {
		return err
	}
	if a.ExplicitlyTrustedOriginFor(ctx, uri) || sameOrigin(c.ClientID, uri) {
		return nil
	}
	for _, d := range opts.discoveries {
		if d.ID == id && d.allowsJWKSURI(ctx, a, c.ClientID, uri) {
			return nil
		}
	}
	return jwksURIOriginProblem()
}

// allowsJWKSURI asks the discovery's hook about a cross-origin jwks_uri.
func (d *ClientDiscovery) allowsJWKSURI(ctx context.Context, a *auth.Auth, clientID, jwksURI string) bool {
	if d.AllowCrossOriginJWKSURI == nil {
		return false
	}
	ok, err := d.AllowCrossOriginJWKSURI(ctx, clientID, jwksURI)
	if err != nil {
		a.Logger().ErrorContext(ctx, `oauth-provider: client discovery "`+d.ID+`" AllowCrossOriginJWKSURI failed`, "error", err)
		return false
	}
	return ok
}

// sameOrigin compares the web origins of two HTTP(S) URLs: scheme, host in
// ASCII and numeric port, with the default port dropped.
func sameOrigin(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil {
		return false
	}
	origin, ok := publicnet.Origin(ua)
	other, _ := publicnet.Origin(ub)
	return ok && origin == other
}
