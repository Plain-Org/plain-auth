package goapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	"golang.org/x/oauth2"
)

// A sealed state cookie survives a secret rotation while the old secret is
// still listed, and answers state_invalid once it is gone; the state cookie
// lives five minutes beside a stored flow and ten when it holds the flow.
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
	for strategy, want := range map[auth.OAuthStateStrategy]int{auth.OAuthStateDatabase: 300, auth.OAuthStateCookie: 600} {
		current.Store(http.Handler(node(strategy, old)))
		if _, maxAge := start(browser()); maxAge != want {
			t.Errorf("the %s state cookie lives %d seconds, want %d", strategy, maxAge, want)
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
		if u, err := url.Parse(started.URL); err != nil || u.Query().Get("redirect_uri") != app.URL+"/api/auth/callback/local" {
			t.Fatalf("the authorization URL named redirect_uri %q", u.Query().Get("redirect_uri"))
		}
		authorized, err := c.Get(started.URL)
		if err != nil {
			t.Fatal(err)
		}
		authorized.Body.Close()
		// The provider's answer at an unconfigured provider's callback lands
		// on the error page and signs nobody in.
		unknown, err := c.Get(strings.Replace(authorized.Header.Get("Location"), "/callback/local?", "/callback/unknown?", 1))
		if err != nil {
			t.Fatal(err)
		}
		unknown.Body.Close()
		for _, cookie := range unknown.Cookies() {
			if strings.HasSuffix(cookie.Name, "session_token") && cookie.MaxAge >= 0 {
				t.Fatal("a callback for an unknown provider set a session")
			}
		}
		if unknown.StatusCode != 302 || !strings.Contains(unknown.Header.Get("Location"), "error=") {
			t.Fatalf("a callback for an unknown provider answered %d %q", unknown.StatusCode, unknown.Header.Get("Location"))
		}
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

// laterFlows reads stored OAuth flows as if the callback came after the
// flow expired.
type laterFlows struct{ *sqlite.Store }

func (s laterFlows) FindOAuthFlow(ctx context.Context, state, binding string, now time.Time) (auth.OAuthFlow, error) {
	return s.Store.FindOAuthFlow(ctx, state, binding, now.Add(10*time.Minute+time.Second))
}

func (s laterFlows) ConsumeOAuthFlow(ctx context.Context, state, binding string, now time.Time) (auth.OAuthFlow, error) {
	return s.Store.ConsumeOAuthFlow(ctx, state, binding, now.Add(10*time.Minute+time.Second))
}

// soonFlows reads stored OAuth flows as if the callback came a second
// before the flow expired.
type soonFlows struct{ *sqlite.Store }

func (s soonFlows) FindOAuthFlow(ctx context.Context, state, binding string, now time.Time) (auth.OAuthFlow, error) {
	return s.Store.FindOAuthFlow(ctx, state, binding, now.Add(10*time.Minute-time.Second))
}

func (s soonFlows) ConsumeOAuthFlow(ctx context.Context, state, binding string, now time.Time) (auth.OAuthFlow, error) {
	return s.Store.ConsumeOAuthFlow(ctx, state, binding, now.Add(10*time.Minute-time.Second))
}

// failingFlows cannot store a flow.
type failingFlows struct{ *sqlite.Store }

func (failingFlows) SaveOAuthFlow(context.Context, auth.OAuthFlow, time.Time) error {
	return errors.New("verification table unavailable")
}

// A stored flow a second before its ten minutes signs in, one past them
// answers state_mismatch at the callback, and a flow that cannot be stored
// fails the sign-in start without a state cookie.
func TestStoredOAuthFlowExpiryAndFailure(t *testing.T) {
	provider := singleUseProvider(t)
	inner, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	var node *auth.Auth
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { node.ServeHTTP(w, r) }))
	defer app.Close()
	build := func(store auth.Store) {
		t.Helper()
		node, err = auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: app.URL, RateLimit: new(bool),
			SocialProviders: map[string]auth.OAuthProvider{"local": {
				Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: provider.URL + "/authorize", TokenURL: provider.URL + "/token"}},
				Resolve: func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) {
					return auth.OAuthProfile{Subject: "subject", Email: "social@example.org", EmailVerified: true, Name: "Social"}, nil
				},
			}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	startReq := func() *http.Response {
		r, _ := http.NewRequest("POST", app.URL+"/api/auth/sign-in/social", bytes.NewReader([]byte(`{"provider":"local","callbackURL":"/home"}`)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", app.URL)
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// finish runs a sign-in through the provider and returns the callback's answer.
	finish := func() *http.Response {
		t.Helper()
		res := startReq()
		var started struct{ URL string }
		_ = json.NewDecoder(res.Body).Decode(&started)
		res.Body.Close()
		authorized, err := c.Get(started.URL)
		if err != nil {
			t.Fatal(err)
		}
		authorized.Body.Close()
		done, err := c.Get(authorized.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		done.Body.Close()
		return done
	}
	build(soonFlows{inner})
	if location := finish().Header.Get("Location"); location != "/home" {
		t.Fatal("a stored flow a second before expiry went to", location)
	}
	build(laterFlows{inner})
	done := finish()
	if location := done.Header.Get("Location"); location != app.URL+"/api/auth/error?error=state_mismatch" {
		t.Fatal("an expired stored flow went to", location)
	}
	for _, cookie := range done.Cookies() {
		if strings.HasSuffix(cookie.Name, "session_token") && cookie.MaxAge >= 0 && cookie.Value != "" {
			t.Fatal("an expired stored flow started a session")
		}
	}
	build(failingFlows{inner})
	res := startReq()
	res.Body.Close()
	if res.StatusCode != 500 {
		t.Fatal("a flow that could not be stored answered", res.StatusCode)
	}
	for _, cookie := range res.Cookies() {
		if strings.HasSuffix(cookie.Name, "oauth_state") && cookie.MaxAge >= 0 && cookie.Value != "" {
			t.Fatal("a flow that could not be stored set a state cookie")
		}
	}
}

// A callback for a provider that is no longer configured settles the state,
// then returns to the flow's error callback with oauth_provider_not_found,
// whether the provider answers with a GET or a form post; the settled flow
// cannot be used again, and without a state the callback goes to the error
// page with state_not_found.
func TestOAuthCallbackForRemovedProvider(t *testing.T) {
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
	node := func(providers map[string]auth.OAuthProvider) http.Handler {
		t.Helper()
		a, err := auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: app.URL, RateLimit: new(bool), SocialProviders: providers})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	local := auth.OAuthProvider{
		Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: provider.URL + "/authorize", TokenURL: provider.URL + "/token"}},
		Resolve: func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) {
			return auth.OAuthProfile{Subject: "subject", Email: "social@example.org", EmailVerified: true, Name: "Social"}, nil
		},
	}
	current.Store(node(map[string]auth.OAuthProvider{"local": local}))
	browser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	// begin starts a sign-in and returns the provider's answer for the callback.
	begin := func(c *http.Client) *url.URL {
		t.Helper()
		r, _ := http.NewRequest("POST", app.URL+"/api/auth/sign-in/social", bytes.NewReader([]byte(`{"provider":"local","callbackURL":"/home","errorCallbackURL":"/oops"}`)))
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
		callback, err := url.Parse(authorized.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return callback
	}
	send := func(c *http.Client, r *http.Request) *http.Response {
		t.Helper()
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	get := func(c *http.Client, target string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest("GET", target, nil)
		return send(c, r)
	}
	first, second := browser(), browser()
	viaGet, viaForm := begin(first), begin(second)
	base, _ := url.Parse(app.URL)
	saved := first.Jar.Cookies(base)
	current.Store(node(map[string]auth.OAuthProvider{"other": local}))
	if done := get(first, viaGet.String()); done.StatusCode != 302 || done.Header.Get("Location") != "/oops?error=oauth_provider_not_found" {
		t.Fatal("a callback for a removed provider answered", done.StatusCode, done.Header.Get("Location"))
	}
	// The same callback with the original state cookie finds no flow.
	replay, _ := http.NewRequest("GET", viaGet.String(), nil)
	for _, c := range saved {
		replay.AddCookie(c)
	}
	if again := send(&http.Client{CheckRedirect: first.CheckRedirect}, replay); again.Header.Get("Location") != app.URL+"/api/auth/error?error=state_mismatch" {
		t.Fatal("the settled flow was used again:", again.Header.Get("Location"))
	}
	form, _ := http.NewRequest("POST", app.URL+viaForm.Path, strings.NewReader(viaForm.RawQuery))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	posted := send(second, form)
	if posted.StatusCode != 302 || !strings.HasPrefix(posted.Header.Get("Location"), app.URL+"/api/auth/callback/local?") {
		t.Fatal("a form post for a removed provider answered", posted.StatusCode, posted.Header.Get("Location"))
	}
	if done := get(second, posted.Header.Get("Location")); done.Header.Get("Location") != "/oops?error=oauth_provider_not_found" {
		t.Fatal("a form-posted callback for a removed provider went to", done.Header.Get("Location"))
	}
	if bare := get(first, app.URL+"/api/auth/callback/local?code=x"); bare.StatusCode != 302 || bare.Header.Get("Location") != app.URL+"/api/auth/error?error=state_not_found" {
		t.Fatal("a callback without a state answered", bare.StatusCode, bare.Header.Get("Location"))
	}
}

// A sign-in without callbackURL returns to the base URL, as in another
// runtime, so every flow carries a callback URL and no_callback_url cannot
// occur.
func TestOAuthDefaultCallback(t *testing.T) {
	provider := singleUseProvider(t)
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var node *auth.Auth
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { node.ServeHTTP(w, r) }))
	defer app.Close()
	node, err = auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: app.URL, RateLimit: new(bool),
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
	r, _ := http.NewRequest("POST", app.URL+"/api/auth/sign-in/social", bytes.NewReader([]byte(`{"provider":"local"}`)))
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
	done, err := c.Get(authorized.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	done.Body.Close()
	if location := done.Header.Get("Location"); location != app.URL {
		t.Fatal("a sign-in without callbackURL returned to", location)
	}
}

// An identity linked to one user answers
// account_already_linked_to_different_user when another user links it;
// once its owner unlinks it, the other user can link it.
func TestRelinkAfterUnlink(t *testing.T) {
	provider := singleUseProvider(t)
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var node *auth.Auth
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { node.ServeHTTP(w, r) }))
	defer app.Close()
	node, err = auth.New(auth.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: app.URL, RateLimit: new(bool), EmailAndPassword: true, AllowDifferentEmails: true,
		SocialProviders: map[string]auth.OAuthProvider{"local": {
			Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: provider.URL + "/authorize", TokenURL: provider.URL + "/token"}},
			Resolve: func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) {
				return auth.OAuthProfile{Subject: "shared", Email: "shared@example.org", EmailVerified: true, Name: "Shared"}, nil
			},
		}}})
	if err != nil {
		t.Fatal(err)
	}
	post := func(c *http.Client, path, body string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest("POST", app.URL+"/api/auth"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", app.URL)
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	user := func(email string) *http.Client {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if res := post(c, "/sign-up/email", `{"name":"User","email":"`+email+`","password":"local fixture password"}`); res.StatusCode != 200 {
			t.Fatal("sign-up answered", res.StatusCode)
		}
		return c
	}
	link := func(c *http.Client) string {
		t.Helper()
		res := post(c, "/link-social", `{"provider":"local","callbackURL":"/done","errorCallbackURL":"/oops"}`)
		var started struct{ URL string }
		_ = json.NewDecoder(res.Body).Decode(&started)
		res.Body.Close()
		authorized, err := c.Get(started.URL)
		if err != nil {
			t.Fatal(err)
		}
		authorized.Body.Close()
		done, err := c.Get(authorized.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		done.Body.Close()
		return done.Header.Get("Location")
	}
	first, second := user("first@example.org"), user("second@example.org")
	if to := link(first); to != "/done" {
		t.Fatal("the first link went to", to)
	}
	if to := link(second); to != "/oops?error=account_already_linked_to_different_user" {
		t.Fatal("linking another user's identity went to", to)
	}
	listed, err := first.Get(app.URL + "/api/auth/list-accounts")
	if err != nil {
		t.Fatal(err)
	}
	var accounts []struct{ ID, ProviderID string }
	_ = json.NewDecoder(listed.Body).Decode(&accounts)
	listed.Body.Close()
	var linked string
	for _, a := range accounts {
		if a.ProviderID == "local" {
			linked = a.ID
		}
	}
	if res := post(first, "/unlink-account", `{"accountId":"`+linked+`"}`); res.StatusCode != 200 {
		data, _ := io.ReadAll(res.Body)
		t.Fatal("unlinking answered", res.StatusCode, string(data))
	}
	if to := link(second); to != "/done" {
		t.Fatal("linking the freed identity went to", to)
	}
}
