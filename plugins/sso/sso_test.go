package sso

import (
	"errors"
	"slices"
	"testing"
)

// New mounts the OIDC routes, adds the domain routes and the SAML metadata
// and assertion routes only when they are configured, and refuses a
// negative provider limit. The logout routes need signing keys and are
// covered by the SAML logout cases.
func TestNewMountsRoutes(t *testing.T) {
	routes := func(o Options) ([]string, map[string]int) {
		t.Helper()
		p, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		if p.ID != "sso" {
			t.Fatal("the plugin ID is", p.ID)
		}
		var out []string
		status := map[string]int{}
		for _, e := range p.Endpoints {
			out = append(out, e.Method+" "+e.Path)
			status[e.Method+" "+e.Path] = e.SuccessStatus
		}
		slices.Sort(out)
		return out, status
	}
	base := []string{"GET /sso/callback", "GET /sso/callback/:providerId", "GET /sso/get-provider", "GET /sso/providers",
		"POST /sign-in/sso", "POST /sso/delete-provider", "POST /sso/register", "POST /sso/update-provider"}
	if got, _ := routes(Options{}); !slices.Equal(got, base) {
		t.Fatal("the default routes are", got)
	}
	domains, status := routes(Options{DomainVerification: &DomainVerificationOptions{}})
	want := slices.Sorted(slices.Values(append(slices.Clone(base), "POST /sso/request-domain-verification", "POST /sso/verify-domain")))
	if !slices.Equal(domains, want) || status["POST /sso/request-domain-verification"] != 201 || status["POST /sso/verify-domain"] != 204 {
		t.Fatal("the domain routes are", domains, status)
	}
	saml, _ := routes(Options{SAML: &SAMLOptions{}})
	for _, route := range []string{"GET /sso/saml2/sp/metadata", "POST /sso/saml2/sp/acs/:providerId", "GET /sso/saml2/sp/acs/:providerId"} {
		if !slices.Contains(saml, route) {
			t.Fatal("the SAML routes miss", route, saml)
		}
	}
	negative := -1
	if _, err := New(Options{ProvidersLimit: &negative}); err == nil {
		t.Fatal("a negative provider limit was accepted")
	}
}

// A SAML callback URL may not carry a fragment.
func TestSAMLCallbackURLFragment(t *testing.T) {
	body := func(callback string) []byte {
		return []byte(`{"entryPoint":"https://idp.example/sso","idpMetadata":{"entityID":"https://idp.example"},"callbackUrl":"` + callback + `"}`)
	}
	if _, err := DecodeSAMLConfig(body("/home#section")); !errors.Is(err, ErrInvalidSAML) {
		t.Fatal("a callback URL with a fragment was accepted:", err)
	}
	if _, err := DecodeSAMLConfig(body("/home")); err != nil {
		t.Fatal("a plain callback URL was refused:", err)
	}
}
