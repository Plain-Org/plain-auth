package goapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	"golang.org/x/oauth2"
)

// A sealed state cookie survives a secret rotation while the old secret is
// still listed, and answers state_invalid once it is gone; the state cookie
// lives as long as the flow, ten minutes, for both strategies.
func TestOAuthStateSecretRotation(t *testing.T) {
	provider := singleUseProvider(t)
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var current atomic.Value
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current.Load().(http.Handler).ServeHTTP(w, r)
	}))
	defer app.Close()
	base := app.URL
	node := func(strategy auth.OAuthStateStrategy, secrets ...auth.VersionedSecret) *auth.Auth {
		t.Helper()
		a, err := auth.New(auth.Options{Store: store, Secrets: secrets, BaseURL: base, RateLimit: new(bool), OAuthStateStrategy: strategy,
			SocialProviders: map[string]auth.OAuthProvider{"local": {
				Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: provider.URL + "/authorize", TokenURL: provider.URL + "/token"}},
				Resolve: func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) {
					return auth.OAuthProfile{Subject: "subject", Email: "social@example.org", EmailVerified: true, Name: "Social"}, nil
				},
			}}})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	old := auth.VersionedSecret{Version: 1, Value: strings.Repeat("o", 32)}
	next := auth.VersionedSecret{Version: 2, Value: strings.Repeat("n", 32)}
	browser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	// start begins a sign-in and returns the app callback and the state cookie's Max-Age.
	start := func(c *http.Client) (string, int) {
		t.Helper()
		r, _ := http.NewRequest("POST", base+"/api/auth/sign-in/social", bytes.NewReader([]byte(`{"provider":"local","callbackURL":"/home"}`)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", base)
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		maxAge := -1
		for _, cookie := range res.Cookies() {
			if strings.HasSuffix(cookie.Name, "oauth_state") {
				maxAge = cookie.MaxAge
			}
		}
		var started struct{ URL string }
		_ = json.NewDecoder(res.Body).Decode(&started)
		authorized, err := c.Get(started.URL)
		if err != nil {
			t.Fatal(err)
		}
		authorized.Body.Close()
		return authorized.Header.Get("Location"), maxAge
	}
	finish := func(c *http.Client, callback string) string {
		t.Helper()
		res, err := c.Get(callback)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		for _, cookie := range res.Cookies() {
			if strings.HasSuffix(cookie.Name, "session_token") && cookie.MaxAge >= 0 && cookie.Value != "" {
				return res.Header.Get("Location") + " (session)"
			}
		}
		return res.Header.Get("Location")
	}
	for _, strategy := range []auth.OAuthStateStrategy{auth.OAuthStateDatabase, auth.OAuthStateCookie} {
		current.Store(http.Handler(node(strategy, old)))
		if _, maxAge := start(browser()); maxAge != 600 {
			t.Errorf("the %s state cookie lives %d seconds, want 600", strategy, maxAge)
		}
	}
	for name, tc := range map[string]struct {
		secrets []auth.VersionedSecret
		want    string
	}{
		"old secret kept":    {[]auth.VersionedSecret{next, old}, base + "/home (session)"},
		"old secret dropped": {[]auth.VersionedSecret{next}, base + "/api/auth/error?error=state_invalid"},
	} {
		current.Store(http.Handler(node(auth.OAuthStateCookie, old)))
		c := browser()
		callback, _ := start(c)
		current.Store(http.Handler(node(auth.OAuthStateCookie, tc.secrets...)))
		if got := finish(c, callback); got != tc.want && strings.TrimPrefix(got, base) != strings.TrimPrefix(tc.want, base) {
			t.Errorf("%s: the callback went to %q, want %q", name, got, tc.want)
		}
	}
}

// A provider callback with a trailing slash completes with
// SkipTrailingSlashes and answers 404 without it; a callback without a
// provider segment is not a route.
func TestOAuthCallbackRoutes(t *testing.T) {
	provider := singleUseProvider(t)
	for _, skip := range []bool{false, true} {
		store, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		var node *auth.Auth
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { node.ServeHTTP(w, r) }))
		defer app.Close()
		node, err = auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: app.URL, RateLimit: new(bool), SkipTrailingSlashes: skip,
			SocialProviders: map[string]auth.OAuthProvider{"local": {
				Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: provider.URL + "/authorize", TokenURL: provider.URL + "/token"}},
				Resolve: func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) {
					return auth.OAuthProfile{Subject: "subject", Email: "social@example.org", EmailVerified: true, Name: "Social"}, nil
				},
			}}})
		if err != nil {
			t.Fatal(err)
		}
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		r, _ := http.NewRequest("POST", app.URL+"/api/auth/sign-in/social", bytes.NewReader([]byte(`{"provider":"local","callbackURL":"/home"}`)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", app.URL)
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		var started struct{ URL string }
		_ = json.NewDecoder(res.Body).Decode(&started)
		res.Body.Close()
		authorized, err := c.Get(started.URL)
		if err != nil {
			t.Fatal(err)
		}
		authorized.Body.Close()
		callback := strings.Replace(authorized.Header.Get("Location"), "/callback/local?", "/callback/local/?", 1)
		done, err := c.Get(callback)
		if err != nil {
			t.Fatal(err)
		}
		done.Body.Close()
		if skip && (done.StatusCode != 302 || !strings.HasSuffix(done.Header.Get("Location"), "/home")) || !skip && done.StatusCode != 404 {
			t.Errorf("with SkipTrailingSlashes=%v the slashed callback answered %d %q", skip, done.StatusCode, done.Header.Get("Location"))
		}
		for _, path := range []string{"/api/auth/callback", "/api/auth/callback/"} {
			res, err := c.Get(app.URL + path + "?code=x&state=y")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 404 || res.Header.Get("Location") != "" {
				t.Errorf("%s answered %d %q", path, res.StatusCode, res.Header.Get("Location"))
			}
		}
	}
}
