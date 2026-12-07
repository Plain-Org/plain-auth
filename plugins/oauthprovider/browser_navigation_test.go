package oauthprovider

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/memory"
)

// A fetch request is never a browser navigation, whatever it accepts; a
// navigation or an HTML Accept is.
func TestBrowserNavigation(t *testing.T) {
	for _, tc := range []struct {
		mode, accept string
		want         bool
	}{
		{"cors", "text/html", false},
		{"cors", "", false},
		{"navigate", "", true},
		{"", "text/html,application/xhtml+xml", true},
		{"", "application/xhtml+xml", true},
		{"", "application/json", false},
		{"no-cors", "", false},
	} {
		h := http.Header{}
		if tc.mode != "" {
			h.Set("Sec-Fetch-Mode", tc.mode)
		}
		if tc.accept != "" {
			h.Set("Accept", tc.accept)
		}
		if got := browserNavigation(h); got != tc.want {
			t.Errorf("mode %q accept %q is a navigation: %v, want %v", tc.mode, tc.accept, got, tc.want)
		}
	}
}

// A continued authorization keeps answering a fetch with JSON and a
// navigation with the page, whatever the fetch accepts.
func TestContinuedAuthorizationAccept(t *testing.T) {
	a, err := auth.New(auth.Options{Store: memory.New(), BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, accept, want string }{
		{"cors", "text/html", "application/json"},
		{"navigate", "", "text/html"},
		{"", "text/html", "text/html"},
		{"", "application/json", "application/json"},
	} {
		r := httptest.NewRequest("POST", "https://auth.example/api/auth/oauth2/continue", nil)
		if tc.mode != "" {
			r.Header.Set("Sec-Fetch-Mode", tc.mode)
		}
		if tc.accept != "" {
			r.Header.Set("Accept", tc.accept)
		}
		next := accountAuthorizationRequest(auth.EndpointContext{Auth: a, Request: r}, url.Values{"client_id": {"c"}}, false)
		if got := next.Header.Get("Accept"); got != tc.want {
			t.Errorf("mode %q accept %q continued with Accept %q, want %q", tc.mode, tc.accept, got, tc.want)
		}
	}
}
