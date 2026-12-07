package goapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	authn "github.com/Plain-Org/plain-auth"
)

// On HTTPS the session cookie is HttpOnly, Secure and SameSite=Lax by
// default.
func TestSecureCookieDefaults(t *testing.T) {
	auth := newHTTPAuth(t, authn.Options{BaseURL: "https://auth.example"})
	h := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}
	res := serve(t, auth, "POST", "/api/auth/sign-up/email", `{"name":"Sam","email":"sam@example.test","password":"local fixture password"}`, h, 200)
	found := false
	for _, c := range res.Cookies() {
		if c.Name == "__Secure-authn.session_token" || c.Name == "authn.session_token" {
			found = true
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("the session cookie is HttpOnly=%v Secure=%v SameSite=%v", c.HttpOnly, c.Secure, c.SameSite)
			}
		}
	}
	if !found {
		t.Fatal("no session cookie was set")
	}
}

// A relative callback or redirect URL must start with a single slash: a
// path, query and fragment pass, while a protocol-relative URL,
// backslashes, encoded separators and control characters are refused.
func TestRelativeCallbackRules(t *testing.T) {
	auth := newHTTPAuth(t, authn.Options{BaseURL: "https://auth.example", RateLimit: new(bool),
		SendResetPassword: func(context.Context, authn.MailLink) error { return nil }})
	h := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}
	code := func(res *http.Response) string {
		data, _ := io.ReadAll(res.Body)
		var out struct{ Code string }
		_ = json.Unmarshal(data, &out)
		return out.Code
	}
	quote := func(s string) string {
		raw, _ := json.Marshal(s)
		return string(raw)
	}
	serve(t, auth, "POST", "/api/auth/request-password-reset", `{"email":"nobody@example.test","redirectTo":"/orders?view=recent#today"}`, h, 200)
	serve(t, auth, "POST", "/api/auth/sign-in/email", `{"email":"nobody@example.test","password":"wrong password here","callbackURL":"/orders?view=recent#today"}`, h, 401)
	// An encoded separator stays refused when the path also holds a byte
	// that would be escaped, such as a space or a non-ASCII letter.
	for _, bad := range []string{"//evil.example", `/\evil.example`, "/a%2Fb", "/a%5Cb", "/x\r\ny", "/x\ty", "/%2F%2Fevil.example/ x", "/%2f%2fevil.example/é", "/a%5cb x"} {
		if got := code(serve(t, auth, "POST", "/api/auth/request-password-reset", `{"email":"nobody@example.test","redirectTo":`+quote(bad)+`}`, h, 403)); got != "INVALID_REDIRECT_URL" {
			t.Errorf("redirectTo %q answered %s", bad, got)
		}
		if got := code(serve(t, auth, "POST", "/api/auth/sign-in/email", `{"email":"nobody@example.test","password":"wrong password here","callbackURL":`+quote(bad)+`}`, h, 403)); got != "INVALID_CALLBACK_URL" {
			t.Errorf("callbackURL %q answered %s", bad, got)
		}
	}
}
