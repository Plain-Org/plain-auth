package goapi_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
)

func TestPluginRegistrationAndDispatch(t *testing.T) {
	calls := 0
	handle := func(ctx authn.EndpointContext) (any, error) {
		calls++
		ctx.ResponseHeader.Set("X-Fixture", "received")
		if ctx.Body["value"] != "sample" || ctx.Auth == nil {
			t.Fatal("missing plugin context")
		}
		return ctx.Body, nil
	}
	ep := authn.Endpoint{Method: "POST", Path: "/fixture", Handler: handle}
	auth := newHTTPAuth(t, authn.Options{BaseURL: "https://auth.example", Plugins: []authn.Plugin{{ID: "example", Endpoints: []authn.Endpoint{ep}}}})
	h := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}
	serve(t, auth, "GET", "/api/auth/fixture", "", nil, 404)
	res := serve(t, auth, "POST", "/api/auth/fixture", `{"value":"sample"}`, h, 200)
	if res.Header.Get("X-Fixture") != "received" {
		t.Fatal("missing plugin header")
	}
	h.Set("Cookie", "theme=light")
	h.Set("Origin", "https://other.example")
	serve(t, auth, "POST", "/api/auth/fixture", `{"value":"sample"}`, h, 403)
	h.Set("Origin", "https://auth.example")
	serve(t, auth, "POST", "/api/auth/fixture", `{"callbackURL":"https://other.example"}`, h, 403)
	if calls != 1 {
		t.Fatalf("expected one plugin dispatch, got %d", calls)
	}

	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, plugins := range [][]authn.Plugin{
		{{ID: ""}},
		{{ID: "  "}},
		{{ID: "duplicate"}, {ID: "duplicate"}},
		{{ID: "first", Endpoints: []authn.Endpoint{ep}}, {ID: "second", Endpoints: []authn.Endpoint{ep}}},
		{{ID: "collision", Endpoints: []authn.Endpoint{{Method: "GET", Path: "/ok", Handler: handle}}}},
		{{ID: "invalid", Endpoints: []authn.Endpoint{{Method: "POST", Path: "invalid", Handler: handle}}}},
	} {
		_, err := authn.New(authn.Options{Store: store, BaseURL: "http://auth.example", Secret: "unit-test-secret-0123456789-abcdefghijk", Plugins: plugins})
		if err == nil {
			t.Fatalf("expected invalid registration: %+v", plugins)
		}
	}
	// A plugin may set only its ID.
	if _, err := authn.New(authn.Options{Store: store, BaseURL: "http://auth.example", Secret: "unit-test-secret-0123456789-abcdefghijk", Plugins: []authn.Plugin{{ID: "only-id"}}}); err != nil {
		t.Fatal("a plugin with only an ID was refused:", err)
	}
}

// A plugin endpoint's RateLimit applies to that endpoint alone; a host's
// RateLimitRules entry for the path replaces it, and a rule without a
// limit or window is refused.
func TestPluginEndpointRateLimit(t *testing.T) {
	on := true
	hello := func(authn.EndpointContext) (any, error) { return map[string]bool{"ok": true}, nil }
	plugin := func(rule *authn.RateLimitRule) authn.Plugin {
		return authn.Plugin{ID: "my-plugin", Endpoints: []authn.Endpoint{{Method: "GET", Path: "/my-plugin/hello-world", Handler: hello, RateLimit: rule}}}
	}
	auth := newHTTPAuth(t, authn.Options{BaseURL: "https://auth.example", RateLimit: &on, Plugins: []authn.Plugin{plugin(&authn.RateLimitRule{Max: 2, Window: time.Minute})}})
	h := http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	serve(t, auth, "GET", "/api/auth/my-plugin/hello-world", "", h, 200)
	serve(t, auth, "GET", "/api/auth/my-plugin/hello-world", "", h, 200)
	limited := serve(t, auth, "GET", "/api/auth/my-plugin/hello-world", "", h, 429)
	if limited.Header.Get("X-Retry-After") == "" {
		t.Fatal("the plugin endpoint's limit answered without X-Retry-After")
	}
	// Other routes keep the default rule.
	serve(t, auth, "GET", "/api/auth/ok", "", h, 200)
	// A host rule for the path wins.
	host := newHTTPAuth(t, authn.Options{BaseURL: "https://auth.example", RateLimit: &on, Plugins: []authn.Plugin{plugin(&authn.RateLimitRule{Max: 1, Window: time.Minute})},
		RateLimitRules: map[string]*authn.RateLimitRule{"/my-plugin/hello-world": {Max: 5, Window: time.Minute}}})
	for range 5 {
		serve(t, host, "GET", "/api/auth/my-plugin/hello-world", "", h, 200)
	}
	serve(t, host, "GET", "/api/auth/my-plugin/hello-world", "", h, 429)
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, rule := range []*authn.RateLimitRule{{Max: 0, Window: time.Minute}, {Max: 2, Window: 0}} {
		if _, err := authn.New(authn.Options{Store: store, BaseURL: "http://auth.example", Secret: "unit-test-secret-0123456789-abcdefghijk", Plugins: []authn.Plugin{plugin(rule)}}); err == nil {
			t.Errorf("a plugin rate limit %+v was accepted", rule)
		}
	}
}

func TestPluginStatusOnlyError(t *testing.T) {
	plain := &authn.APIError{Status: http.StatusBadRequest}
	if plain.Error() != "" {
		t.Fatalf("plain APIError changed its native message: %q", plain.Error())
	}
	empty := fmt.Errorf("role update: %w", authn.StatusOnlyError(http.StatusBadRequest))
	pointer := authn.StatusOnlyError(http.StatusForbidden)
	var api *authn.APIError
	if !errors.As(empty, &api) || api.Status != http.StatusBadRequest || api.Message != http.StatusText(http.StatusBadRequest) {
		t.Fatalf("status-only error lost its native APIError: %#v", api)
	}
	for _, test := range []struct {
		name, body string
		status     int
		err        error
	}{
		{"plain", "{\"message\":\"\"}\n", 400, plain},
		{"status-only", "", 400, empty},
		{"status-only-pointer", "", 403, &pointer},
		{"invalid-status", "", 500, authn.StatusOnlyError(0)},
	} {
		t.Run(test.name, func(t *testing.T) {
			ep := authn.Endpoint{Method: http.MethodGet, Path: "/fixture", Handler: func(authn.EndpointContext) (any, error) { return nil, test.err }}
			a := newHTTPAuth(t, authn.Options{BaseURL: "https://auth.example", Plugins: []authn.Plugin{{ID: "fixture", Endpoints: []authn.Endpoint{ep}}}})
			r := httptest.NewRequest(http.MethodGet, "https://auth.example/api/auth/fixture", nil)
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != test.status || w.Body.String() != test.body {
				t.Fatalf("wire status and body: %d %q", w.Code, w.Body.String())
			}
		})
	}
}
