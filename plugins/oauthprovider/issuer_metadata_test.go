package oauthprovider_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlstore"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

func TestIssuerDiscoveryConfiguration(t *testing.T) {
	for _, opts := range []op.IssuerMetadataOptions{
		{Scopes: []string{"unconfigured"}},
		{TokenAuthMethods: []string{}},
		{TokenAuthMethods: []string{"client_secret_basic", "client_secret_basic"}},
		{TokenAuthMethods: []string{"unsupported"}},
	} {
		if _, err := op.New(op.Options{Scopes: []string{"read"}, Metadata: opts}); err == nil {
			t.Error("accepted invalid advertised configuration", opts)
		}
	}
	if _, err := op.New(op.Options{GrantTypes: []string{"client_credentials"}, Metadata: op.IssuerMetadataOptions{TokenAuthMethods: []string{"none"}}}); err == nil {
		t.Fatal("advertised unauthenticated machine clients")
	}
}

func TestMetadataResponse(t *testing.T) {
	input := map[string]string{"service": "reports"}
	for _, tc := range []struct {
		headers http.Header
		cache   string
	}{
		{nil, "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400"},
		{http.Header{"cache-control": {"private"}, "Content-Type": {"text/plain"}, "X-Version": {"1", "2"}}, "private"},
		{http.Header{"Cache-Control": {""}}, ""},
	} {
		input["service"] = "reports"
		response, err := op.NewMetadataResponse(input, tc.headers)
		if err != nil {
			t.Fatal(err)
		}
		input["service"] = "changed"
		if values := tc.headers["X-Version"]; len(values) > 0 {
			values[0] = "changed"
		}
		w := httptest.NewRecorder()
		response.ServeHTTP(w, httptest.NewRequest("GET", "/publisher", nil))
		if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != tc.cache ||
			w.Body.String() != `{"service":"reports"}` || (tc.cache == "private" && !slices.Equal(w.Header().Values("X-Version"), []string{"1", "2"})) {
			t.Fatalf("unexpected response %d %v %s", w.Code, w.Header(), w.Body.String())
		}
	}
	if _, err := op.NewMetadataResponse(make(chan int), nil); err == nil {
		t.Fatal("accepted a value that cannot be serialized")
	}
}

func TestIssuerDiscoveryMounts(t *testing.T) {
	s, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"oauth-provider", "jwt"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	base := "https://accounts.example.test"
	const wellKnown = "/.well-known/oauth-authorization-server"
	const mount = "/auth"
	scopes := []string{"read", "openid", "write"}
	headers := http.Header{"Cache-Control": {"private, max-age=5"}, "X-Discovery": {"auth"}}
	meta := op.IssuerMetadataOptions{Scopes: scopes, Headers: headers}
	p, err := op.New(op.Options{GrantTypes: []string{"client_credentials"}, Scopes: scopes, Registration: op.RegistrationOptions{Enabled: true}, Metadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	scopes[0], headers["X-Discovery"][0] = "changed", "changed"
	build := func(plugin auth.Plugin, store auth.Store, jwtIssuer string, disabled []string) (*auth.Auth, error) {
		t.Helper()
		plugins := []auth.Plugin{plugin}
		if jwtIssuer != "" {
			signing, err := auth.NewJWT(auth.JWTOptions{JWKSPath: "/keys", Issuer: jwtIssuer})
			if err != nil {
				t.Fatal(err)
			}
			plugins = append(plugins, signing)
		}
		return auth.New(auth.Options{BaseURL: base, BasePath: mount, Secret: strings.Repeat("a", 48), Store: store, Plugins: plugins, DisabledPaths: disabled})
	}
	for _, tc := range []struct {
		issuer string
		paths  []string
	}{
		{"", []string{wellKnown + mount, mount + wellKnown}},
		{"https://issuer.example.test", []string{wellKnown}},
		{"https://issuer.example.test/", []string{wellKnown}},
		{"https://issuer.example.test/ten%2Fant/v2/", []string{wellKnown + "/ten%2Fant/v2", "/ten%2Fant/v2" + wellKnown}},
		{"http://localhost:9999/dev", []string{wellKnown + "/dev", "/dev" + wellKnown}},
		// The published issuer drops a query, a fragment and one trailing
		// slash, as another runtime publishes it.
		{"https://issuer.example.test/tenant/?invalid=issuer#part", []string{wellKnown + "/tenant", "/tenant" + wellKnown}},
	} {
		a, err := build(p, s, tc.issuer, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(a.WellKnownPaths(), tc.paths) {
			t.Fatalf("issuer %q published paths %v", tc.issuer, a.WellKnownPaths())
		}
		doc, err := op.GetAuthorizationServerConfig(a)
		if tc.issuer != "" && a.OAuthIssuer() != strings.TrimSuffix(strings.Split(strings.Split(tc.issuer, "?")[0], "#")[0], "/") {
			t.Fatal("the issuer was not published without its query, fragment and trailing slash", tc.issuer, a.OAuthIssuer())
		}
		if err != nil || doc.Issuer != a.OAuthIssuer() || doc.TokenEndpoint != base+mount+"/oauth2/token" ||
			!slices.Equal(doc.ScopesSupported, []string{"read", "write"}) || doc.RegistrationEndpoint == "" {
			t.Fatal("unexpected issuer metadata", doc, err)
		}
		if (tc.issuer != "") != (doc.JWKSURI == base+mount+"/keys") {
			t.Fatal("unexpected signing key URL", doc.JWKSURI)
		}
		mux := http.NewServeMux()
		for _, path := range a.WellKnownPaths() {
			mux.Handle(path, a)
		}
		mux.Handle(mount+"/", a)
		for _, path := range tc.paths {
			raw, ok := a.WellKnownJSON(path)
			if !ok {
				t.Fatal(path)
			}
			doc.ScopesSupported[0], raw[0] = "changed", '!'
			r := httptest.NewRequest(http.MethodGet, "https://untrusted.example.test"+path+"?ignored=1", nil)
			r.Header.Set("Forwarded", "host=untrusted.example.test;proto=http")
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != 200 || w.Header().Get("X-Discovery") != "auth" || w.Header().Get("Cache-Control") != "private, max-age=5" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") ||
				w.Header().Get("Access-Control-Allow-Origin") != "" || strings.Contains(w.Body.String(), "changed") ||
				strings.Contains(w.Body.String(), "untrusted") || w.Body.Bytes()[0] != '{' {
				t.Fatalf("GET %s: %d %v %s", path, w.Code, w.Header(), w.Body.String())
			}
			extraSlash := httptest.NewRecorder()
			a.ServeHTTP(extraSlash, httptest.NewRequest(http.MethodGet, path+"/", nil))
			if extraSlash.Code != 404 {
				t.Fatalf("unexpected alias at %s/", path)
			}
		}
	}
	a, err := build(p, s, base+mount, []string{"/keys", "/oauth2/register", "/oauth2/introspect", "/oauth2/revoke", wellKnown})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := op.GetAuthorizationServerConfig(a)
	if err != nil || len(a.WellKnownPaths()) != 1 || doc.JWKSURI != "" || doc.RegistrationEndpoint != "" ||
		doc.IntrospectionEndpoint != "" || doc.RevocationEndpoint != "" || len(doc.IntrospectionEndpointAuthMethods) != 0 || len(doc.RevocationEndpointAuthMethods) != 0 {
		t.Fatal("advertised a disabled route", doc, err)
	}
	type machineOnly struct {
		auth.Store
		op.ConsentStore
		op.MachineTokenStore
	}
	basic := machineOnly{s, s, s}
	plain, err := op.New(op.Options{})
	if err != nil {
		t.Fatal(err)
	}
	type consentOnly struct {
		auth.Store
		op.ConsentStore
	}
	readOnly, err := build(plain, consentOnly{s, s}, "", nil)
	if err != nil || len(readOnly.WellKnownPaths()) != 0 {
		t.Fatal("published a machine issuer without an issuance store", err)
	}
	a, err = build(plain, basic, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = op.GetAuthorizationServerConfig(a)
	if err != nil || doc.ScopesSupported == nil || len(doc.ScopesSupported) != 0 || !slices.Equal(doc.TokenEndpointAuthMethods, []string{"client_secret_basic", "client_secret_post"}) ||
		doc.IntrospectionEndpoint != "" || doc.RevocationEndpoint != "" || len(doc.TokenEndpointAuthSigningAlgorithms) != 0 || len(doc.DPoPSigningAlgorithms) != 0 {
		t.Fatal("advertised unavailable store features", doc, err)
	}
	explicitJWT, err := op.New(op.Options{Metadata: op.IssuerMetadataOptions{TokenAuthMethods: []string{"private_key_jwt"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := build(explicitJWT, basic, "", nil); err == nil {
		t.Fatal("accepted an unavailable explicitly advertised method")
	}
	restricted, err := op.New(op.Options{DPoP: op.DPoPOptions{SigningAlgorithms: []string{}},
		Metadata: op.IssuerMetadataOptions{TokenAuthMethods: []string{"client_secret_post"}, Scopes: []string{}}})
	if err != nil {
		t.Fatal(err)
	}
	a, err = build(restricted, s, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = op.GetAuthorizationServerConfig(a)
	if err != nil || doc.DPoPSigningAlgorithms == nil || len(doc.DPoPSigningAlgorithms) != 0 ||
		!slices.Equal(doc.TokenEndpointAuthMethods, []string{"client_secret_post"}) || !slices.Contains(doc.TokenEndpointAuthSigningAlgorithms, "RS256") {
		t.Fatal("unexpected explicit capability lists", doc, err)
	}
	disabled, err := op.New(op.Options{Metadata: op.IssuerMetadataOptions{Disabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	noGrants, err := op.New(op.Options{GrantTypes: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		plugin   auth.Plugin
		issuer   string
		disabled []string
	}{
		{disabled, "", nil}, {noGrants, "", nil}, {p, "http://untrusted.example.test", nil},
		{p, "", []string{"/oauth2/token"}},
	} {
		a, err := build(tc.plugin, s, tc.issuer, tc.disabled)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := op.GetAuthorizationServerConfig(a); !errors.Is(err, auth.ErrNotFound) || len(a.WellKnownPaths()) != 0 {
			t.Fatal("unexpected discovery document", err)
		}
	}
}

// Each mounted discovery document is JSON with the default cache rule when
// Metadata.Headers sets none, for the authorization server and OpenID
// documents alike.
func TestDiscoveryDefaultHeaders(t *testing.T) {
	s, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"oauth-provider", "jwt"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p, err := op.New(op.Options{})
	if err != nil {
		t.Fatal(err)
	}
	sign, err := auth.NewJWT(auth.JWTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(auth.Options{BaseURL: "https://accounts.example.test", Secret: strings.Repeat("a", 48), Store: s, Plugins: []auth.Plugin{p, sign}})
	if err != nil {
		t.Fatal(err)
	}
	paths := a.WellKnownPaths()
	for _, want := range []string{"/.well-known/oauth-authorization-server/api/auth", "/.well-known/openid-configuration"} {
		if !slices.ContainsFunc(paths, func(p string) bool { return strings.HasPrefix(p, want) || strings.HasSuffix(p, want) }) {
			t.Fatal("a discovery document was not mounted", want, paths)
		}
	}
	for _, path := range paths {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || w.Header().Get("Cache-Control") != "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400" {
			t.Fatal("a discovery document lacks its JSON type or default cache rule", path, w.Code, w.Header())
		}
	}
	// Metadata.Headers replaces the defaults on the OpenID document too.
	custom, err := op.New(op.Options{Metadata: op.IssuerMetadataOptions{Headers: http.Header{"Cache-Control": {"no-store"}, "X-Discovery": {"openid"}}}})
	if err != nil {
		t.Fatal(err)
	}
	a, err = auth.New(auth.Options{BaseURL: "https://accounts.example.test", Secret: strings.Repeat("a", 48), Store: s, Plugins: []auth.Plugin{custom, sign}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration/api/auth", nil))
	if w.Code == 404 {
		w = httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/.well-known/openid-configuration", nil))
	}
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Discovery") != "openid" {
		t.Fatal("the OpenID document did not take the configured headers", w.Code, w.Header(), a.WellKnownPaths())
	}
}

// Extensions add discovery fields to the served document without replacing
// the provider's own, see the OpenID type on every path while OpenID is
// advertised, the first extension wins a shared field, and a field that
// cannot be encoded fails the host.
func TestExtensionMetadata(t *testing.T) {
	s, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"oauth-provider", "jwt"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	const base = "https://extensions.example.test"
	var seen []op.MetadataInput
	first := op.Extension{Metadata: func(in op.MetadataInput) map[string]any {
		seen = append(seen, in)
		return map[string]any{"credential_issuer": base + "/" + in.Type, "issuer": "forged", "token_endpoint": "forged", "registration_endpoint": "forged", "shared": "first",
			"end_session_endpoint": "forged", "backchannel_logout_supported": "forged"}
	}}
	second := op.Extension{Metadata: func(op.MetadataInput) map[string]any { return map[string]any{"shared": "second"} }}
	var logs strings.Builder
	build := func(scopes []string, extensions ...op.Extension) (*auth.Auth, error) {
		p, err := op.New(op.Options{Scopes: scopes, Extensions: extensions})
		if err != nil {
			t.Fatal(err)
		}
		signing, err := auth.NewJWT(auth.JWTOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("e", 48), Store: s, Plugins: []auth.Plugin{p, signing},
			Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	}
	a, err := build([]string{"openid", "read"}, first, op.Extension{}, second)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/.well-known/oauth-authorization-server/api/auth", "/api/auth/.well-known/openid-configuration"} {
		kind := op.MetadataOpenIDConfiguration
		raw, ok := a.WellKnownJSON(path)
		if !ok {
			t.Fatal("no discovery document at", path)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if doc["credential_issuer"] != base+"/"+kind || doc["issuer"] != base+"/api/auth" || doc["token_endpoint"] != base+"/api/auth/oauth2/token" || doc["shared"] != "first" {
			t.Fatal("an extension field was missing or replaced a provider field", path, doc)
		}
		if _, ok := doc["registration_endpoint"]; ok {
			t.Fatal("an extension added an endpoint the provider does not serve", path)
		}
		if doc["end_session_endpoint"] != base+"/api/auth/oauth2/end-session" {
			t.Fatal("an extension replaced the provider's end-session endpoint", path, doc["end_session_endpoint"])
		}
		if doc["backchannel_logout_supported"] != true || doc["backchannel_logout_session_supported"] != true {
			t.Fatal("an extension replaced the back-channel logout flags", path, doc)
		}
	}
	if len(seen) != 1 || seen[0].Type != op.MetadataOpenIDConfiguration || seen[0].OpenID == nil || seen[0].Server.Issuer != base+"/api/auth" {
		t.Fatal("extensions did not see the OpenID document", seen)
	}
	// Without OpenID the authorization-server document has its own type.
	seen = nil
	plain, err := build([]string{"read"}, first)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := plain.WellKnownJSON("/.well-known/oauth-authorization-server/api/auth")
	if len(seen) != 1 || seen[0].Type != op.MetadataAuthorizationServer || seen[0].OpenID != nil || !strings.Contains(string(raw), `"credential_issuer":"`+base+`/oauth-authorization-server"`) {
		t.Fatal("extensions did not see the authorization-server document", seen, string(raw))
	}
	// That document does not declare an end-session endpoint, so an
	// extension may add one, as in another runtime, but not the logout flags.
	if !strings.Contains(string(raw), `"end_session_endpoint":"forged"`) || !strings.Contains(string(raw), `"backchannel_logout_supported":true`) || strings.Contains(string(raw), `"registration_endpoint"`) {
		t.Fatal("the authorization-server document took the wrong extension fields", string(raw))
	}
	if !strings.Contains(logs.String(), "OAuth provider extensions supplied the same discovery field") || !strings.Contains(logs.String(), "field=shared") {
		t.Fatal("a shared extension field was not logged", logs.String())
	}
	if _, err := build([]string{"read"}, op.Extension{Metadata: func(op.MetadataInput) map[string]any { return map[string]any{"broken": func() {}} }}); err == nil {
		t.Fatal("an extension field that cannot be encoded was accepted")
	}
}

// Client discoveries' fields go under the provider's, a later discovery
// winning; a field the provider declares stays the provider's even when
// absent, except client_id_metadata_document_supported; an extension cannot
// replace a discovery's field; and none is advertised for discovered
// clients unless the methods are set explicitly. New refuses an empty or
// repeated discovery ID and a discovery without Matches or Resolve, and a
// store that cannot hold discovered clients is refused.
// Discovery publishes the DPoP proof algorithms the issuer accepts: EdDSA,
// ES256, ES512, PS256 and RS256 by default, or the configured list.
func TestDiscoveryDPoPAlgorithms(t *testing.T) {
	s, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"oauth-provider"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for _, tc := range []struct {
		configured, want []string
	}{
		{nil, []string{"EdDSA", "ES256", "ES512", "PS256", "RS256"}},
		{[]string{"ES256", "RS256"}, []string{"ES256", "RS256"}},
	} {
		p, err := op.New(op.Options{Scopes: []string{"read"}, DPoP: op.DPoPOptions{SigningAlgorithms: tc.configured}})
		if err != nil {
			t.Fatal(err)
		}
		a, err := auth.New(auth.Options{BaseURL: "https://dpop-discovery.example.test", Secret: strings.Repeat("d", 48), Store: s, Plugins: []auth.Plugin{p}})
		if err != nil {
			t.Fatal(err)
		}
		raw, ok := a.WellKnownJSON("/.well-known/oauth-authorization-server/api/auth")
		var doc struct {
			Algorithms []string `json:"dpop_signing_alg_values_supported"`
		}
		if !ok || json.Unmarshal(raw, &doc) != nil || !slices.Equal(doc.Algorithms, tc.want) {
			t.Fatal("discovery published", doc.Algorithms, "for", tc.configured)
		}
	}
}

func TestDiscoveryMetadata(t *testing.T) {
	s, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"oauth-provider"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	const base = "https://discoveries.example.test"
	never := func(string) bool { return false }
	resolve := func(context.Context, op.DiscoveryRequest) (*op.DiscoveredClient, error) { return nil, nil }
	first := op.ClientDiscovery{ID: "first", Matches: never, Resolve: resolve, Metadata: map[string]any{"client_id_metadata_document_supported": true, "x_shared": "first", "x_first": 1}}
	second := op.ClientDiscovery{ID: "second", Matches: never, Resolve: resolve, Metadata: map[string]any{"x_shared": "second", "issuer": "forged", "registration_endpoint": "forged"}}
	contributor := op.Extension{Metadata: func(in op.MetadataInput) map[string]any {
		if in.Discovery["x_shared"] != "second" {
			t.Error("the contributor did not see the discovery fields", in.Discovery)
		}
		return map[string]any{"x_shared": "extension", "x_extension": true}
	}}
	build := func(opts op.Options, after ...func()) map[string]any {
		t.Helper()
		opts.Scopes = []string{"read"}
		p, err := op.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		// A change to the caller's maps after New is not served.
		for _, f := range after {
			f()
		}
		a, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("d", 48), Store: s, Plugins: []auth.Plugin{p}})
		if err != nil {
			t.Fatal(err)
		}
		raw, ok := a.WellKnownJSON("/.well-known/oauth-authorization-server/api/auth")
		var doc map[string]any
		if !ok || json.Unmarshal(raw, &doc) != nil {
			t.Fatal("no discovery document", string(raw))
		}
		return doc
	}
	opts := op.Options{Extensions: []op.Extension{{ClientDiscoveries: []op.ClientDiscovery{first}}, {ClientDiscoveries: []op.ClientDiscovery{second}}, contributor}}
	opts.Authorization.LoginPage, opts.Authorization.ConsentPage = "/login", "/consent"
	doc := build(opts, func() { first.Metadata["x_first"] = 2 })
	if doc["client_id_metadata_document_supported"] != true || doc["x_shared"] != "second" || doc["x_first"] != 1.0 || doc["x_extension"] != true || doc["issuer"] != base+"/api/auth" {
		t.Fatal("the discovery fields were merged wrongly", doc)
	}
	if _, ok := doc["registration_endpoint"]; ok {
		t.Fatal("a discovery published an endpoint the provider does not serve", doc)
	}
	if methods, _ := doc["token_endpoint_auth_methods_supported"].([]any); len(methods) == 0 || methods[0] != "none" {
		t.Fatal("none was not advertised for discovered clients", doc["token_endpoint_auth_methods_supported"])
	}
	opts.Metadata.TokenAuthMethods = []string{"client_secret_basic"}
	if methods, _ := build(opts)["token_endpoint_auth_methods_supported"].([]any); len(methods) != 1 || methods[0] != "client_secret_basic" {
		t.Fatal("explicit methods were not kept", methods)
	}
	// The typed getter reads the flag back.
	p, err := op.New(op.Options{Scopes: []string{"read"}, Extensions: []op.Extension{{ClientDiscoveries: []op.ClientDiscovery{first}}}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("d", 48), Store: s, Plugins: []auth.Plugin{p}})
	if err != nil {
		t.Fatal(err)
	}
	if config, err := op.GetAuthorizationServerConfig(a); err != nil || !config.ClientIDMetadataDocumentSupported {
		t.Fatal("the typed flag was not read back", config, err)
	}
	// Refused configurations.
	for name, discoveries := range map[string][]op.Extension{
		"empty ID":  {{ClientDiscoveries: []op.ClientDiscovery{{Matches: never, Resolve: resolve}}}},
		"repeated":  {{ClientDiscoveries: []op.ClientDiscovery{first}}, {ClientDiscoveries: []op.ClientDiscovery{first}}},
		"no match":  {{ClientDiscoveries: []op.ClientDiscovery{{ID: "x", Resolve: resolve}}}},
		"no lookup": {{ClientDiscoveries: []op.ClientDiscovery{{ID: "x", Matches: never}}}},
	} {
		if _, err := op.New(op.Options{Scopes: []string{"read"}, Extensions: discoveries}); err == nil {
			t.Error("a bad discovery was accepted", name)
		}
	}
	if _, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("d", 48), Store: undiscovering{s}, Plugins: []auth.Plugin{p}}); err == nil || !strings.Contains(err.Error(), "DiscoveredClientStore") {
		t.Fatal("a store without discovered clients was accepted", err)
	}
}

// undiscovering hides the store's discovered clients behind a method of
// another signature.
type undiscovering struct{ *sqlstore.Store }

func (undiscovering) LookupDiscoveredClient() {}

// A base URL whose path ends in one or more slashes publishes every
// endpoint under the mount without a doubled slash.
func TestTrailingSlashBaseURL(t *testing.T) {
	s, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"oauth-provider", "jwt"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	const mount = "https://issuer.example.test/api/auth"
	for _, base := range []string{mount + "/", mount + "//"} {
		p, err := op.New(op.Options{Scopes: []string{"openid", "profile"}, Registration: op.RegistrationOptions{Enabled: true}})
		if err != nil {
			t.Fatal(err)
		}
		signing, err := auth.NewJWT(auth.JWTOptions{})
		if err != nil {
			t.Fatal(err)
		}
		a, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("a", 48), Store: s, Plugins: []auth.Plugin{p, signing}})
		if err != nil {
			t.Fatal(err)
		}
		server, err := op.GetAuthorizationServerConfig(a)
		if err != nil {
			t.Fatal(err)
		}
		openid, err := op.GetOpenIDConfig(a)
		if err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string]string{
			"authorization": server.AuthorizationEndpoint, "token": server.TokenEndpoint, "introspection": server.IntrospectionEndpoint,
			"revocation": server.RevocationEndpoint, "registration": server.RegistrationEndpoint, "jwks": server.JWKSURI,
			"userinfo": openid.UserInfoEndpoint, "end session": openid.EndSessionEndpoint, "openid token": openid.TokenEndpoint,
		} {
			if !strings.HasPrefix(got, mount+"/") || strings.Contains(strings.TrimPrefix(got, "https://"), "//") {
				t.Errorf("base %q published the %s endpoint as %q", base, name, got)
			}
		}
	}
}

// A browser issuer with the jwt plugin publishes its authorization endpoint,
// code-flow features, client authentication methods with their algorithms,
// the back-channel logout flags and its key set; without the jwt plugin the
// flags are false and there is no key set; a remote key set is published as
// configured.
func TestBrowserIssuerMetadata(t *testing.T) {
	s, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"oauth-provider", "jwt"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	const base = "https://issuer.example.test"
	build := func(signing *auth.JWTOptions) op.AuthorizationServerMetadata {
		t.Helper()
		p, err := op.New(op.Options{GrantTypes: []string{"authorization_code", "refresh_token", "client_credentials"}, Scopes: []string{"read"},
			Registration: op.RegistrationOptions{Enabled: true, AllowUnauthenticated: true}})
		if err != nil {
			t.Fatal(err)
		}
		plugins := []auth.Plugin{p}
		if signing != nil {
			jwtPlugin, err := auth.NewJWT(*signing)
			if err != nil {
				t.Fatal(err)
			}
			plugins = append(plugins, jwtPlugin)
		}
		a, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("a", 48), Store: s, Plugins: plugins})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := op.GetAuthorizationServerConfig(a)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	doc := build(&auth.JWTOptions{})
	algs := doc.TokenEndpointAuthSigningAlgorithms
	if doc.AuthorizationEndpoint != base+"/api/auth/oauth2/authorize" || !slices.Equal(doc.ResponseTypesSupported, []string{"code"}) ||
		!slices.Equal(doc.ResponseModesSupported, []string{"query"}) || !slices.Equal(doc.CodeChallengeMethodsSupported, []string{"S256"}) || !doc.AuthorizationResponseIssuerSupported {
		t.Fatal("the code flow was not published", doc)
	}
	if !slices.Equal(doc.TokenEndpointAuthMethods, []string{"none", "client_secret_basic", "client_secret_post", "private_key_jwt"}) ||
		slices.Contains(doc.IntrospectionEndpointAuthMethods, "none") || slices.Contains(doc.RevocationEndpointAuthMethods, "none") || len(doc.IntrospectionEndpointAuthMethods) == 0 {
		t.Fatal("the client authentication methods were wrong", doc.TokenEndpointAuthMethods, doc.IntrospectionEndpointAuthMethods, doc.RevocationEndpointAuthMethods)
	}
	if len(algs) == 0 || !slices.Equal(doc.IntrospectionEndpointAuthSigningAlgorithms, algs) || !slices.Equal(doc.RevocationEndpointAuthSigningAlgorithms, algs) {
		t.Fatal("the assertion algorithms differ", algs, doc.IntrospectionEndpointAuthSigningAlgorithms, doc.RevocationEndpointAuthSigningAlgorithms)
	}
	if !doc.BackchannelLogoutSupported || !doc.BackchannelLogoutSessionSupported || doc.JWKSURI != base+"/api/auth/jwks" {
		t.Fatal("the jwt plugin's logout flags or key set were not published", doc)
	}
	if plain := build(nil); plain.BackchannelLogoutSupported || plain.BackchannelLogoutSessionSupported || plain.JWKSURI != "" {
		t.Fatal("an issuer without the jwt plugin published logout or keys", plain)
	}
	if remote := build(&auth.JWTOptions{Algorithm: "ES256", RemoteJWKSURL: "https://keys.example.test/jwks.json"}); remote.JWKSURI != "https://keys.example.test/jwks.json" {
		t.Fatal("the remote key set was not published", remote.JWKSURI)
	}
}
