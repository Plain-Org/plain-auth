package plainauth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A fetch request, marked by Sec-Fetch-Mode: cors or a JSON Accept, gets
// the registered redirect as JSON; a browser navigation gets a 302.
func TestRegisteredOAuthRedirectForFetch(t *testing.T) {
	for _, tc := range []struct {
		mode, accept string
		json         bool
	}{
		{"cors", "", true},
		{"cors", "text/html", true},
		{"", "application/json", true},
		{"navigate", "text/html", false},
		{"", "", false},
	} {
		r := httptest.NewRequest("GET", "https://auth.example/api/auth/oauth2/authorize", nil)
		if tc.mode != "" {
			r.Header.Set("Sec-Fetch-Mode", tc.mode)
		}
		if tc.accept != "" {
			r.Header.Set("Accept", tc.accept)
		}
		c := EndpointContext{Request: r, ResponseHeader: http.Header{}}
		out := c.RegisteredOAuthRedirect("https://client.example/cb?code=x")
		body, isJSON := out.(map[string]any)
		if isJSON != tc.json || isJSON && (body["redirect"] != true || body["url"] != "https://client.example/cb?code=x") {
			t.Errorf("mode %q accept %q answered %#v", tc.mode, tc.accept, out)
		}
		if c.ResponseHeader.Get("Cache-Control") != "no-store" || c.ResponseHeader.Get("Referrer-Policy") != "no-referrer" {
			t.Error("the redirect answer can be cached or leak its referrer")
		}
	}
}
