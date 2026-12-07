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

// A provider token endpoint that answers with a redirect is not followed,
// on the code exchange or on a refresh, so the credentials never reach the
// redirect's target.
func TestProviderTokenRedirectsNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer target.Close()
	var redirect atomic.Bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authorize":
			back := r.URL.Query().Get("redirect_uri") + "?code=grant&state=" + r.URL.Query().Get("state")
			http.Redirect(w, r, back, http.StatusFound)
		case "/token":
			if redirect.Load() {
				http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"access","refresh_token":"refresh","token_type":"Bearer","expires_in":3600}`))
		}
	}))
	defer provider.Close()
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
	signIn := func() *http.Response {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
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
		done, err := c.Get(authorized.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		done.Body.Close()
		return done
	}
	redirect.Store(true)
	if done := signIn(); !strings.Contains(done.Header.Get("Location"), "/oops?error=") || elsewhere.Load() != 0 {
		t.Fatalf("a redirected code exchange answered %q and reached the target %d times", done.Header.Get("Location"), elsewhere.Load())
	}
	redirect.Store(false)
	done := signIn()
	var cookie *http.Cookie
	for _, c := range done.Cookies() {
		if strings.HasSuffix(c.Name, "session_token") && c.MaxAge >= 0 {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("the sign-in did not complete:", done.Header.Get("Location"))
	}
	read := httptest.NewRequest("GET", app.URL+"/api/auth/get-session", nil)
	read.AddCookie(cookie)
	session, err := node.GetSession(t.Context(), read.Header)
	if err != nil || session == nil {
		t.Fatal(err)
	}
	accounts, err := store.ListUserAccounts(t.Context(), session.User.ID)
	if err != nil || len(accounts) != 1 {
		t.Fatal(accounts, err)
	}
	redirect.Store(true)
	r := httptest.NewRequest("POST", app.URL+"/api/auth/refresh-token", strings.NewReader(`{"accountId":"`+accounts[0].ID+`"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", app.URL)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	node.ServeHTTP(w, r)
	if w.Code == 200 || elsewhere.Load() != 0 {
		t.Fatalf("a redirected refresh answered %d and reached the target %d times", w.Code, elsewhere.Load())
	}
}

// A native app's request without Origin, Referer or fetch metadata and
// without cookies can sign up, sign in and read its session.
func TestNativeAppRequestsWithoutOrigin(t *testing.T) {
	node := newHTTPAuth(t, auth.Options{BaseURL: "https://auth.example", RateLimit: new(bool)})
	h := http.Header{"Content-Type": {"application/json"}}
	for _, path := range []string{"/api/auth/sign-up/email", "/api/auth/sign-in/email"} {
		res := serve(t, node, "POST", path, `{"name":"Native","email":"native@example.test","password":"local fixture password"}`, h, 200)
		var out struct{ Token string }
		_ = json.NewDecoder(res.Body).Decode(&out)
		var session *http.Cookie
		for _, c := range res.Cookies() {
			if strings.HasSuffix(c.Name, "session_token") {
				session = c
			}
		}
		if out.Token == "" || session == nil {
			t.Fatalf("%s gave a native app no session", path)
		}
		read := serve(t, node, "GET", "/api/auth/get-session", "", http.Header{"Cookie": {session.Name + "=" + session.Value}}, 200)
		var current struct{ User struct{ Email string } }
		if json.NewDecoder(read.Body).Decode(&current) != nil || current.User.Email != "native@example.test" {
			t.Fatalf("%s: the session cookie did not read the user", path)
		}
	}
}
