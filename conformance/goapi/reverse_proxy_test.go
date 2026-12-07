package goapi_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	"github.com/Plain-Org/plain-auth/client"
)

// Behind a frontend that forwards /api/auth to the API host, the session
// cookie belongs to the frontend host alone, the frontend origin passes the
// origin check, and sign-in, session reads and sign-out work through it.
func TestReverseProxyOnFrontendOrigin(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var node *authn.Auth
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { node.ServeHTTP(w, r) }))
	defer api.Close()
	apiURL, _ := url.Parse(api.URL)
	proxy := httputil.NewSingleHostReverseProxy(apiURL)
	director := proxy.Director
	proxy.Director = func(r *http.Request) {
		director(r)
		r.Host = apiURL.Host
	}
	var cookies []*http.Cookie
	frontend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/auth/") {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(&recordingWriter{ResponseWriter: w, seen: &cookies}, r)
	}))
	defer frontend.Close()
	node, err = authn.New(authn.Options{Store: store, Secret: strings.Repeat("s", 32), BaseURL: frontend.URL, EmailAndPassword: true, RateLimit: new(bool)})
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	c, err := client.New(frontend.URL, &http.Client{Jar: jar})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignUpEmail(t.Context(), client.SignUpRequest{Name: "Proxy", Email: "proxy@example.test", Password: "local fixture password"}); err != nil {
		t.Fatal("sign-up through the proxy failed:", err)
	}
	for _, cookie := range cookies {
		if strings.HasSuffix(cookie.Name, "session_token") && cookie.Domain != "" {
			t.Fatal("the session cookie named a domain:", cookie.Domain)
		}
	}
	frontendURL, _ := url.Parse(frontend.URL)
	if len(jar.Cookies(frontendURL)) == 0 {
		t.Fatal("the frontend host holds no session cookie")
	}
	session, err := c.GetSession(t.Context())
	if err != nil || session == nil || session.User.Email != "proxy@example.test" {
		t.Fatal("the session did not read through the proxy:", session, err)
	}
	if err := c.SignOut(t.Context()); err != nil {
		t.Fatal("sign-out through the proxy failed:", err)
	}
	if session, err := c.GetSession(t.Context()); err != nil || session != nil {
		t.Fatal("the session outlived sign-out through the proxy:", session, err)
	}
}

// recordingWriter keeps the cookies a response sets.
type recordingWriter struct {
	http.ResponseWriter
	seen *[]*http.Cookie
}

func (w *recordingWriter) WriteHeader(status int) {
	*w.seen = append(*w.seen, (&http.Response{Header: w.Header()}).Cookies()...)
	w.ResponseWriter.WriteHeader(status)
}
