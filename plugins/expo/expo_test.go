package expo_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlstore"
	"github.com/Plain-Org/plain-auth/plugins/anonymous"
	"github.com/Plain-Org/plain-auth/plugins/expo"
	"github.com/Plain-Org/plain-auth/plugins/magiclink"
	"github.com/Plain-Org/plain-auth/schema"
	"golang.org/x/oauth2"
)

const base = "https://auth.test"

type fixture struct {
	t     *testing.T
	auth  *auth.Auth
	links []string
}

// newFixture builds an instance with the plugin, a browser-ready provider
// "local", an ID-token-only provider "idonly", magic links and anonymous
// sign-in.
func newFixture(t *testing.T, strategy auth.OAuthStateStrategy, o expo.Options, hooks auth.EndpointHooks) *fixture {
	t.Helper()
	store, err := sqlstore.OpenWithOptions(t.Context(), "sqlite", ":memory:", []string{"anonymous"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	f := &fixture{t: t}
	links, err := magiclink.New(magiclink.Options{Send: func(_ context.Context, m auth.MagicLinkMessage) error {
		f.links = append(f.links, m.URL)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	guests, err := anonymous.New(anonymous.Options{})
	if err != nil {
		t.Fatal(err)
	}
	profile := func(context.Context, *oauth2.Token, string) (auth.OAuthProfile, error) {
		return auth.OAuthProfile{Subject: "subject", Email: "app@example.test", EmailVerified: true, Name: "App user"}, nil
	}
	local := auth.OAuthProvider{Config: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: "https://provider.test/authorize", TokenURL: "https://provider.test/token"}},
		ExchangeCode: func(context.Context, oauth2.Config, string, string, url.Values) (*oauth2.Token, error) {
			return &oauth2.Token{AccessToken: "access"}, nil
		}, Resolve: profile}
	idonly := auth.OAuthProvider{Config: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{AuthURL: "https://idonly.test/authorize", TokenURL: "https://idonly.test/token"}},
		RequireClientSecret: true, Resolve: profile}
	f.auth, err = auth.New(auth.Options{Store: store, BaseURL: base, Secret: strings.Repeat("e", 32), RateLimit: new(bool), EmailAndPassword: true, OAuthStateStrategy: strategy,
		TrustedOrigins: []string{"myapp://", "https://trusted.test", "chrome-extension://abcdef"}, Hooks: hooks,
		SocialProviders: map[string]auth.OAuthProvider{"local": local, "idonly": idonly},
		Plugins:         []auth.Plugin{links, guests, expo.New(o)}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// serve sends a request as the app or a browser would.
func (f *fixture) serve(method, target string, header http.Header, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range header {
		r.Header[k] = v
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	f.auth.ServeHTTP(w, r)
	return w
}

// jar keeps cookies as a browser or the app's client would: a later
// expiry replaces a cookie, an expired one removes it.
type jar map[string]string

func (j jar) merge(lines []string) {
	for _, line := range lines {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			continue
		}
		if c.MaxAge < 0 {
			delete(j, c.Name)
		} else {
			j[c.Name] = c.Value
		}
	}
}

func (j jar) header() http.Header {
	var parts []string
	for name, value := range j {
		parts = append(parts, name+"="+value)
	}
	if len(parts) == 0 {
		return http.Header{}
	}
	return http.Header{"Cookie": {strings.Join(parts, "; ")}}
}

// splitCookieText splits the cookie parameter the way the app's client
// does: on a comma that starts another name=value pair.
func splitCookieText(text string) []string {
	var out []string
	start := 0
	for i := 0; i < len(text); i++ {
		if text[i] != ',' {
			continue
		}
		rest := strings.TrimLeft(text[i+1:], " ")
		eq, semi := strings.Index(rest, "="), strings.IndexAny(rest, ";,")
		if eq > 0 && (semi < 0 || eq < semi) {
			out = append(out, strings.TrimSpace(text[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(text[start:]))
}

func appHeaders(j jar) http.Header {
	h := j.header()
	h.Set("Expo-Origin", "myapp://")
	return h
}

func sessionToken(lines []string) (string, bool) {
	for _, line := range lines {
		if c, err := http.ParseSetCookie(line); err == nil && strings.HasSuffix(c.Name, ".session_token") {
			return c.Value, c.MaxAge >= 0 && c.Value != ""
		}
	}
	return "", false
}

// startSignIn starts a social sign-in from the app and returns the
// authorization URL and the app's jar holding the state cookie.
func (f *fixture) startSignIn(app jar, callback string) string {
	f.t.Helper()
	w := f.serve("POST", base+"/api/auth/sign-in/social", appHeaders(app), `{"provider":"local","callbackURL":"`+callback+`"}`)
	var out struct {
		URL      string
		Redirect bool
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Redirect {
		f.t.Fatal("the app's sign-in did not start", w.Code, w.Body.String())
	}
	app.merge(w.Result().Header.Values("Set-Cookie"))
	return out.URL
}

func sessionTokenOf(j jar) (string, bool) {
	for name, value := range j {
		if strings.HasSuffix(name, ".session_token") {
			return value, value != ""
		}
	}
	return "", false
}

func stateCookie(j jar) string {
	for name, value := range j {
		if strings.HasSuffix(name, ".oauth_state") {
			return value
		}
	}
	return ""
}

// callback answers the authorization URL as the provider would, in browser.
func (f *fixture) callback(browser jar, authorization string) *httptest.ResponseRecorder {
	f.t.Helper()
	u, _ := url.Parse(authorization)
	cb := u.Query().Get("redirect_uri") + "?" + url.Values{"code": {"c"}, "state": {u.Query().Get("state")}}.Encode()
	w := f.serve("GET", cb, browser.header(), "")
	browser.merge(w.Result().Header.Values("Set-Cookie"))
	return w
}

func proxyURL(authorization, oauthState string) string {
	q := url.Values{"authorizationURL": {authorization}}
	if oauthState != "" {
		q.Set("oauthState", oauthState)
	}
	return base + "/api/auth/expo-authorization-proxy?" + q.Encode()
}

// A request without an Origin takes the Expo-Origin header unless the
// override is off; an explicit Origin is kept; repeated values are joined
// and so refused.
func TestOriginOverride(t *testing.T) {
	var seen []string
	record := auth.EndpointHooks{Before: []auth.EndpointHook{{Match: func(c *auth.HookContext) bool { return c.Path == "/sign-in/email" }, Run: func(c *auth.HookContext) error {
		seen = append(seen, c.Request.Header.Get("Origin"))
		return nil
	}}}}
	body := `{"email":"nobody@example.test","password":"some password here"}`
	f := newFixture(t, auth.OAuthStateDatabase, expo.Options{}, record)
	f.serve("POST", base+"/api/auth/sign-in/email", http.Header{"Expo-Origin": {"myapp://"}}, body)
	f.serve("POST", base+"/api/auth/sign-in/email", http.Header{"Expo-Origin": {"myapp://"}, "Origin": {"https://trusted.test"}}, body)
	if len(seen) != 2 || seen[0] != "myapp://" || seen[1] != "https://trusted.test" {
		t.Fatal("the origin the hooks saw", seen)
	}
	if w := f.serve("POST", base+"/api/auth/sign-in/email", http.Header{"Expo-Origin": {"myapp://", "myapp://"}, "Cookie": {"x=1"}}, body); w.Code != 403 {
		t.Fatal("repeated Expo-Origin values passed", w.Code, w.Body.String())
	}
	off := newFixture(t, auth.OAuthStateDatabase, expo.Options{DisableOriginOverride: true}, auth.EndpointHooks{})
	if w := off.serve("POST", base+"/api/auth/sign-in/email", http.Header{"Expo-Origin": {"myapp://"}, "Cookie": {"x=1"}}, body); w.Code != 403 {
		t.Fatal("Expo-Origin was copied with the override off", w.Code, w.Body.String())
	}
	untrusted := newFixture(t, auth.OAuthStateDatabase, expo.Options{}, auth.EndpointHooks{})
	if w := untrusted.serve("POST", base+"/api/auth/sign-in/email", http.Header{"Expo-Origin": {"otherapp://"}, "Cookie": {"x=1"}}, body); w.Code != 403 {
		t.Fatal("an untrusted Expo-Origin passed", w.Code, w.Body.String())
	}
}

// Under both state strategies, the app starts a social sign-in, the proxy
// plants its state cookie in the app's browser, and the callback hands the
// session to the app's deep link while the browser keeps none, so a second
// round trip in the same browser works too.
func TestSocialSignInRoundTrip(t *testing.T) {
	for _, strategy := range []auth.OAuthStateStrategy{auth.OAuthStateDatabase, auth.OAuthStateCookie} {
		t.Run(string(strategy), func(t *testing.T) {
			f := newFixture(t, strategy, expo.Options{}, auth.EndpointHooks{})
			browser := jar{}
			const landing = "myapp:///dashboard?tab=feed&a=1"
			for round := range 2 {
				app := jar{}
				authorization := f.startSignIn(app, landing)
				value := stateCookie(app)
				w := f.serve("GET", proxyURL(authorization, value), browser.header(), "")
				lines := w.Result().Header.Values("Set-Cookie")
				planted, err := http.ParseSetCookie(lines[0])
				if w.Code != 302 || w.Header().Get("Location") != authorization || len(lines) != 1 || err != nil || planted.Value != value ||
					planted.MaxAge != 600 || !planted.HttpOnly || !planted.Secure || w.Header().Get("Referrer-Policy") != "no-referrer" {
					t.Fatal("the proxy did not plant the state cookie", round, w.Code, w.Header())
				}
				browser.merge(lines)
				w = f.callback(browser, authorization)
				// The deep link starts with the callback URL as the app sent it,
				// which the app's client matches by prefix on Android.
				target, err := url.Parse(w.Header().Get("Location"))
				if w.Code != 302 || err != nil || !strings.HasPrefix(w.Header().Get("Location"), landing+"&cookie=") {
					t.Fatal("the callback did not return to the app", round, w.Code, w.Header().Get("Location"))
				}
				forwarded := splitCookieText(target.Query().Get("cookie"))
				token, live := sessionToken(forwarded)
				if !live {
					t.Fatal("the deep link carried no session", forwarded)
				}
				if _, kept := sessionToken(w.Result().Header.Values("Set-Cookie")); kept {
					t.Fatal("the browser kept the app's session")
				}
				app.merge(forwarded)
				if stateCookie(app) != "" {
					t.Fatal("the app kept the spent state cookie")
				}
				got := f.serve("GET", base+"/api/auth/get-session", appHeaders(app), "")
				if got.Code != 200 || !strings.Contains(got.Body.String(), "app@example.test") || !strings.Contains(app.header().Get("Cookie"), token) {
					t.Fatal("the app's session did not work", got.Code, got.Body.String())
				}
				// A cookie-bearing change from the app passes the origin
				// check through the copied Expo-Origin.
				if changed := f.serve("POST", base+"/api/auth/update-user", appHeaders(app), `{"name":"Renamed"}`); changed.Code != 200 {
					t.Fatal("the app's signed-in change was refused", changed.Code, changed.Body.String())
				}
			}
			// Without the planted cookie the callback fails on the error page.
			app := jar{}
			authorization := f.startSignIn(app, "myapp:///dashboard")
			w := f.callback(jar{}, authorization)
			if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, base+"/api/auth/error?") || !strings.Contains(loc, "state_mismatch") || strings.Contains(loc, "cookie=") {
				t.Fatal("a callback without the state cookie answered", w.Code, loc)
			}
		})
	}
}

// The proxy refuses, with no cookie set, anything but a configured
// browser-ready provider's authorization endpoint carrying a state, and an
// oauthState that names no pending app sign-in for it.
func TestProxyRefusals(t *testing.T) {
	for _, strategy := range []auth.OAuthStateStrategy{auth.OAuthStateDatabase, auth.OAuthStateCookie} {
		t.Run(string(strategy), func(t *testing.T) {
			f := newFixture(t, strategy, expo.Options{}, auth.EndpointHooks{})
			app := jar{}
			authorization := f.startSignIn(app, "myapp:///dashboard")
			value := stateCookie(app)
			web := jar{}
			webAuthorization := f.startSignIn(web, "https://trusted.test/home")
			// A sign-in the app starts while it holds a session is bound to it.
			signedIn := jar{}
			f.serve("POST", base+"/api/auth/sign-up/email", http.Header{"Origin": {base}}, `{"name":"Owner","email":"owner@example.test","password":"owner password here"}`)
			w := f.serve("POST", base+"/api/auth/sign-in/email", http.Header{"Origin": {base}}, `{"email":"owner@example.test","password":"owner password here"}`)
			signedIn.merge(w.Result().Header.Values("Set-Cookie"))
			bound := f.startSignIn(signedIn, "myapp:///dashboard")
			// A sign-in an anonymous guest starts would link the guest into
			// whoever finishes it.
			guest := jar{}
			guest.merge(f.serve("POST", base+"/api/auth/sign-in/anonymous", appHeaders(guest), "").Result().Header.Values("Set-Cookie"))
			if _, ok := sessionTokenOf(guest); !ok {
				t.Fatal("the guest has no session")
			}
			guestFlow := f.startSignIn(guest, "myapp:///dashboard")
			for name, target := range map[string]string{
				"same origin":       base + "/api/auth/callback/local?state=x",
				"http":              "http://provider.test/authorize?state=x",
				"malformed":         "://x",
				"fragment":          "https://provider.test/authorize?state=x#f",
				"trailing hash":     "https://provider.test/authorize?state=x#",
				"no state":          "https://provider.test/authorize",
				"empty state":       "https://provider.test/authorize?state=",
				"other host":        "https://evil.test/authorize?state=x",
				"trusted host":      "https://trusted.test/authorize?state=x",
				"userinfo":          "https://u@provider.test/authorize?state=x",
				"other path":        "https://provider.test/other?state=x",
				"id token only":     "https://idonly.test/authorize?state=x",
				"no flow":           proxyURL(authorization, "unknown-browser"),
				"web callback flow": proxyURL(webAuthorization, stateCookie(web)),
				"signed-in flow":    proxyURL(bound, stateCookie(signedIn)),
				"another url state": proxyURL(webAuthorization, value),
				"guest flow":        proxyURL(guestFlow, stateCookie(guest)),
			} {
				if !strings.HasPrefix(target, base+"/api/auth/expo-authorization-proxy") {
					target = proxyURL(target, "")
				}
				w := f.serve("GET", target, http.Header{}, "")
				if w.Code != 400 || w.Header().Get("Location") != "" || len(w.Result().Header.Values("Set-Cookie")) != 0 {
					t.Errorf("%s answered %d %v", name, w.Code, w.Header())
				}
			}
			for _, target := range []string{base + "/api/auth/expo-authorization-proxy", proxyURL(authorization, value) + "&authorizationURL=x", proxyURL(authorization, value) + "&oauthState=y"} {
				if w := f.serve("GET", target, http.Header{}, ""); w.Code != 400 || !strings.Contains(w.Body.String(), "VALIDATION_ERROR") {
					t.Errorf("%s answered %d %s", target, w.Code, w.Body.String())
				}
			}
			// The endpoint without a cookie, and in another spelling.
			for _, target := range []string{authorization, "https://PROVIDER.test:443/authorize?state=x"} {
				if w := f.serve("GET", proxyURL(target, ""), http.Header{}, ""); w.Code != 302 || len(w.Result().Header.Values("Set-Cookie")) != 0 {
					t.Errorf("%s answered %d %v", target, w.Code, w.Header())
				}
			}
		})
	}
}

// A planted attacker flow finished in a signed-out browser leaves that
// browser without a session: the session goes only to the app's deep link.
func TestPlantedFlowLeavesNoBrowserSession(t *testing.T) {
	f := newFixture(t, auth.OAuthStateDatabase, expo.Options{}, auth.EndpointHooks{})
	attacker := jar{}
	authorization := f.startSignIn(attacker, "myapp:///dashboard")
	victim := jar{}
	victim.merge(f.serve("GET", proxyURL(authorization, stateCookie(attacker)), http.Header{}, "").Result().Header.Values("Set-Cookie"))
	w := f.callback(victim, authorization)
	if !strings.HasPrefix(w.Header().Get("Location"), "myapp:") {
		t.Fatal("the planted flow did not end at the app", w.Header().Get("Location"))
	}
	if got := f.serve("GET", base+"/api/auth/get-session", victim.header(), ""); strings.Contains(got.Body.String(), "app@example.test") {
		t.Fatal("the victim's browser was signed in", got.Body.String())
	}
}

// A magic link to the app carries its session to the app and leaves the
// browser without one; links to HTTPS and browser-extension pages are left
// alone.
func TestDeepLinkCookies(t *testing.T) {
	f := newFixture(t, auth.OAuthStateDatabase, expo.Options{}, auth.EndpointHooks{})
	link := func(callback string) *httptest.ResponseRecorder {
		t.Helper()
		f.links = nil
		w := f.serve("POST", base+"/api/auth/sign-in/magic-link", http.Header{"Origin": {base}}, `{"email":"link@example.test","callbackURL":"`+callback+`"}`)
		if w.Code != 200 || len(f.links) != 1 {
			t.Fatal("no magic link was sent", w.Code, w.Body.String())
		}
		return f.serve("GET", f.links[0], http.Header{}, "")
	}
	w := link("myapp:///dashboard")
	target, err := url.Parse(w.Header().Get("Location"))
	if w.Code != 302 || err != nil || target.Scheme != "myapp" {
		t.Fatal("the magic link did not return to the app", w.Code, w.Header().Get("Location"))
	}
	if _, live := sessionToken(splitCookieText(target.Query().Get("cookie"))); !live {
		t.Fatal("the deep link carried no session", target.Query().Get("cookie"))
	}
	if _, kept := sessionToken(w.Result().Header.Values("Set-Cookie")); kept {
		t.Fatal("the browser kept the app's session")
	}
	for _, callback := range []string{"https://trusted.test/home", "chrome-extension://abcdef/page"} {
		w := link(callback)
		if loc := w.Header().Get("Location"); strings.Contains(loc, "cookie=") || !strings.HasPrefix(loc, callback) {
			t.Fatal("a link to a page was rewritten", callback, loc)
		}
		if _, kept := sessionToken(w.Result().Header.Values("Set-Cookie")); !kept {
			t.Fatal("a browser sign-in lost its session", callback)
		}
	}
}

// A native app signs up and signs in with email and password without
// browser headers, and its cookie-bearing requests pass the origin check
// through the copied Expo-Origin.
func TestEmailSignInFromApp(t *testing.T) {
	f := newFixture(t, auth.OAuthStateDatabase, expo.Options{}, auth.EndpointHooks{})
	app := jar{}
	up := f.serve("POST", base+"/api/auth/sign-up/email", appHeaders(app), `{"name":"App","email":"native@example.test","password":"native password here"}`)
	if up.Code != 200 {
		t.Fatal("sign-up from the app answered", up.Code, up.Body.String())
	}
	app.merge(up.Result().Header.Values("Set-Cookie"))
	in := f.serve("POST", base+"/api/auth/sign-in/email", appHeaders(app), `{"email":"native@example.test","password":"native password here"}`)
	if in.Code != 200 {
		t.Fatal("sign-in from the app answered", in.Code, in.Body.String())
	}
	app.merge(in.Result().Header.Values("Set-Cookie"))
	got := f.serve("GET", base+"/api/auth/get-session", appHeaders(app), "")
	if got.Code != 200 || !strings.Contains(got.Body.String(), "native@example.test") {
		t.Fatal("the app's session did not read", got.Code, got.Body.String())
	}
	if w := f.serve("POST", base+"/api/auth/sign-in/email", app.header(), `{"email":"native@example.test","password":"native password here"}`); w.Code != 403 {
		t.Fatal("a cookie-bearing request without Origin or Expo-Origin passed", w.Code, w.Body.String())
	}
}

// A browser that already holds a session on the auth server cannot finish
// an app's session-free sign-in: the flow is bound to the browser's session
// state, so it lands on the error page and the app gets no session.
func TestBrowserWithWebSession(t *testing.T) {
	for _, strategy := range []auth.OAuthStateStrategy{auth.OAuthStateDatabase, auth.OAuthStateCookie} {
		t.Run(string(strategy), func(t *testing.T) {
			f := newFixture(t, strategy, expo.Options{}, auth.EndpointHooks{})
			browser := jar{}
			web := http.Header{"Origin": {base}}
			browser.merge(f.serve("POST", base+"/api/auth/sign-up/email", web, `{"name":"Web","email":"web@example.test","password":"web password here"}`).Result().Header.Values("Set-Cookie"))
			if _, ok := sessionTokenOf(browser); !ok {
				t.Fatal("the browser has no web session")
			}
			app := jar{}
			authorization := f.startSignIn(app, "myapp:///dashboard")
			browser.merge(f.serve("GET", proxyURL(authorization, stateCookie(app)), browser.header(), "").Result().Header.Values("Set-Cookie"))
			w := f.callback(browser, authorization)
			if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, base+"/api/auth/error?") || !strings.Contains(loc, "state_mismatch") || strings.Contains(loc, "cookie=") {
				t.Fatal("a browser with a web session finished the app's sign-in", w.Code, loc)
			}
		})
	}
}
