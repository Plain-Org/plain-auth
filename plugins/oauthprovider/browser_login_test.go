package oauthprovider

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/memory"
)

// After a sign-in on the login page the continuation drops prompt=login
// whatever the session's age, as another runtime does, and drops max_age
// only for a session created at or after the signed query was issued.
func TestLoginContinuationFreshness(t *testing.T) {
	a, err := auth.New(auth.Options{BaseURL: "https://fresh.example.test", Secret: strings.Repeat("f", 32), Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	fields := url.Values{"response_type": {"code"}, "client_id": {"app"}, "redirect_uri": {"https://app.example.test/cb"}, "scope": {"read"}, "state": {"s"},
		"prompt": {"login consent"}, "max_age": {"0"}, "pa_client": {"client-digest"}, "pa_login": {a.OAuthIssuer()}}
	raw := a.SignOAuthQuery(fields, time.Now().Add(time.Hour))
	signed, err := a.VerifyOAuthQuery(raw)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := strconv.ParseInt(signed.Get("ba_iat"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.UnixMilli(ms)
	c := auth.EndpointContext{Auth: a, Request: httptest.NewRequest("POST", "https://fresh.example.test/api/auth/sign-in/email", nil), ResponseHeader: http.Header{}}
	resume, err := Options{}.prepareLogin(c, raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset time.Duration
		maxAge bool
	}{{-time.Millisecond, true}, {0, false}, {time.Millisecond, false}} {
		r, err := resume(auth.Session{CreatedAt: issued.Add(tc.offset)})
		if err != nil {
			t.Fatal(err)
		}
		q := r.URL.Query()
		if q.Get("prompt") != "consent" || q.Has("max_age") != tc.maxAge {
			t.Fatalf("a session %v from the issue time resumed with prompt %q and max_age %q", tc.offset, q.Get("prompt"), q.Get("max_age"))
		}
	}
}
