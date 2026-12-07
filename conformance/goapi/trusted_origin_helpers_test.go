package goapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
)

// Plugins and hosts can read the trusted origins and check a URL against
// them: the instance's own origin and the configured patterns always, the
// origins TrustedOriginsForRequest adds only within that request, and safe
// relative paths only when asked. DisableOriginCheck changes no answer.
func TestTrustedOriginHelpers(t *testing.T) {
	type answer struct {
		Origins []string
		Trusted map[string]bool
	}
	probes := []string{"https://tenant.example/welcome", "/orders?view=recent", "//evil.example"}
	check := auth.Plugin{ID: "origin-check", Endpoints: []auth.Endpoint{{Method: "GET", Path: "/origin-check", Handler: func(c auth.EndpointContext) (any, error) {
		out := answer{Origins: c.TrustedOrigins(), Trusted: map[string]bool{}}
		for _, raw := range probes {
			out.Trusted[raw] = c.IsTrustedOrigin(raw, true)
		}
		return out, nil
	}}}}
	a := newHTTPAuth(t, auth.Options{BaseURL: "https://auth.example", DisableOriginCheck: true, Plugins: []auth.Plugin{check},
		TrustedOrigins: []string{"https://static.example", "https://*.wild.example", "myapp://"},
		TrustedOriginsForRequest: func(r *http.Request) ([]string, error) {
			if r.Header.Get("X-Tenant") != "" {
				return []string{"https://tenant.example"}, nil
			}
			return nil, nil
		}})
	static := []string{"https://auth.example", "https://static.example", "https://*.wild.example", "myapp://"}
	if got := a.TrustedOrigins(); !slices.Equal(got, static) {
		t.Fatal("the trusted origins are", got)
	}
	for raw, want := range map[string]bool{
		"https://auth.example/callback":  true,
		"https://static.example/home":    true,
		"https://a.wild.example":         true,
		"myapp://callback/done":          true,
		"myapp://callback/%2F%2Fx/ y":    false,
		"https://evil.example":           false,
		"https://tenant.example/welcome": false,
		"javascript:alert(1)":            false,
		"https://user@static.example":    false,
	} {
		if a.IsTrustedOrigin(raw, false) != want || a.IsTrustedOrigin(raw, true) != want {
			t.Errorf("IsTrustedOrigin(%q) is not %v", raw, want)
		}
	}
	for raw, want := range map[string]bool{"/orders?view=recent#top": true, "/orders?next=%2Fhome": true, "//evil.example": false, `/\evil.example`: false, "/a%2Fb": false, "/%2F%2Fevil.example/ x": false, "/a%2Fbé": false, "/x\ty": false} {
		if a.IsTrustedOrigin(raw, true) != want {
			t.Errorf("IsTrustedOrigin(%q, true) is not %v", raw, want)
		}
		if a.IsTrustedOrigin(raw, false) {
			t.Errorf("IsTrustedOrigin(%q, false) trusted a relative path", raw)
		}
	}
	ask := func(tenant bool) answer {
		t.Helper()
		r := httptest.NewRequest("GET", "https://auth.example/api/auth/origin-check", nil)
		if tenant {
			r.Header.Set("X-Tenant", "one")
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		var out answer
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatal("the plugin endpoint answered", w.Code, w.Body.String())
		}
		return out
	}
	with, without := ask(true), ask(false)
	if !slices.Equal(with.Origins, append(slices.Clone(static), "https://tenant.example")) || !slices.Equal(without.Origins, static) {
		t.Fatal("the request's trusted origins are", with.Origins, "and", without.Origins)
	}
	if !with.Trusted["https://tenant.example/welcome"] || without.Trusted["https://tenant.example/welcome"] {
		t.Fatal("a request-added origin was trusted", with.Trusted, without.Trusted)
	}
	if !with.Trusted["/orders?view=recent"] || with.Trusted["//evil.example"] {
		t.Fatal("the endpoint's relative path checks answered", with.Trusted)
	}
}

// With DynamicBaseURL every allowed host is listed on the schemes it can
// serve, then the fallback's origin, then the configured origins.
func TestTrustedOriginsWithDynamicBaseURL(t *testing.T) {
	a := newHTTPAuth(t, auth.Options{DynamicBaseURL: &auth.DynamicBaseURLOptions{AllowedHosts: []string{"app.example", "localhost:3000"}, Fallback: "https://fallback.example"},
		TrustedOrigins: []string{"https://static.example"}})
	want := []string{"https://app.example", "https://localhost:3000", "http://localhost:3000", "https://fallback.example", "https://static.example"}
	if got := a.TrustedOrigins(); !slices.Equal(got, want) {
		t.Fatal("the trusted origins are", got)
	}
	if !a.IsTrustedOrigin("http://localhost:3000/cb", false) || a.IsTrustedOrigin("http://app.example", false) || !a.IsTrustedOrigin("https://fallback.example/cb", false) {
		t.Fatal("the allowed hosts are not trusted on their schemes")
	}
}

// RequireSession answers 401 UNAUTHORIZED without a session and returns the
// caller's session with one.
func TestPluginRequireSession(t *testing.T) {
	who := auth.Plugin{ID: "who", Endpoints: []auth.Endpoint{{Method: "GET", Path: "/who", Handler: func(c auth.EndpointContext) (any, error) {
		s, err := c.RequireSession()
		if err != nil {
			return nil, err
		}
		return map[string]string{"email": s.User.Email}, nil
	}}}}
	a := newHTTPAuth(t, auth.Options{BaseURL: "https://auth.example", RateLimit: new(bool), Plugins: []auth.Plugin{who}})
	h := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}
	var refused struct{ Code, Message string }
	_ = json.NewDecoder(serve(t, a, "GET", "/api/auth/who", "", nil, 401).Body).Decode(&refused)
	if refused.Code != "UNAUTHORIZED" || refused.Message != "Unauthorized" {
		t.Fatal("a signed-out caller got", refused)
	}
	res := serve(t, a, "POST", "/api/auth/sign-up/email", `{"name":"Sam","email":"sam@example.test","password":"local fixture password"}`, h, 200)
	signed := http.Header{}
	for _, c := range res.Cookies() {
		signed.Add("Cookie", c.Name+"="+c.Value)
	}
	var out struct{ Email string }
	_ = json.NewDecoder(serve(t, a, "GET", "/api/auth/who", "", signed, 200).Body).Decode(&out)
	if out.Email != "sam@example.test" {
		t.Fatal("a signed-in caller got", out)
	}
}
