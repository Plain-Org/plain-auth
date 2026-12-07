package oauthprovider_test

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlstore"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

// A host before hook on a login route reads the verified authorization
// request the body's signed oauth_query carries, without the signature,
// expiry and markers; it reads nothing without a query, with a forged one,
// or on a route that takes none.
func TestRequestStateFrom(t *testing.T) {
	s, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"oauth-provider", "jwt"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p, err := op.New(op.Options{Scopes: []string{"openid", "profile"}})
	if err != nil {
		t.Fatal(err)
	}
	var seen []op.RequestState
	var found []bool
	record := auth.EndpointHook{Run: func(c *auth.HookContext) error {
		state, ok := op.RequestStateFrom(c.Request.Context())
		seen, found = append(seen, state), append(found, ok)
		return nil
	}}
	const origin = "https://issuer.example.test"
	a, err := auth.New(auth.Options{BaseURL: origin, Secret: strings.Repeat("a", 48), Store: s, EmailAndPassword: true, RateLimit: new(bool), Plugins: []auth.Plugin{p},
		Hooks: auth.EndpointHooks{Before: []auth.EndpointHook{record}}})
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().Add(-time.Second)
	query := a.SignOAuthQuery(url.Values{"client_id": {"app"}, "scope": {"openid profile"}}, time.Now().Add(time.Minute))
	post := func(path, body string) {
		t.Helper()
		r := httptest.NewRequest("POST", origin+"/api/auth"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		a.ServeHTTP(httptest.NewRecorder(), r)
	}
	post("/sign-in/email", `{"email":"user@example.test","password":"wrong password here","oauth_query":"`+query+`"}`)
	post("/sign-in/email", `{"email":"user@example.test","password":"wrong password here"}`)
	post("/sign-in/email", `{"email":"user@example.test","password":"wrong password here","oauth_query":"`+query+`x"}`)
	post("/update-user", `{"name":"x","oauth_query":"`+query+`"}`)
	if len(found) != 4 {
		t.Fatalf("the hook ran %d times", len(found))
	}
	state := seen[0]
	if !found[0] || state.Query.Get("client_id") != "app" || state.Query.Get("scope") != "openid profile" || len(state.Query) != 2 || state.SignedAt.Before(before) || state.SignedAt.After(time.Now()) {
		t.Fatalf("the hook read %+v, %v", state, found[0])
	}
	if found[1] || found[2] || found[3] {
		t.Fatalf("a request without a valid query on a login route had state: %v", found)
	}
}
