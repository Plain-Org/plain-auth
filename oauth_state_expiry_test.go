package plainauth

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A sealed OAuth state is usable until the flow expires, ten minutes after
// it starts, and answers state_mismatch after that.
func TestSealedOAuthStateExpiry(t *testing.T) {
	a, err := New(Options{Store: &refreshFixture{}, BaseURL: "https://auth.test", Secret: strings.Repeat("s", 32), OAuthStateStrategy: OAuthStateCookie})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Second)
	bind := func(browser string) string { return "binding-of-" + browser }
	flow := OAuthFlow{State: "state-1", Binding: bind("browser-1"), ExpiresAt: start.Add(10 * time.Minute)}
	c := &http.Cookie{}
	if err := a.keepOAuthFlow(t.Context(), http.Header{}, "oauth_state", c, "browser-1", flow, start); err != nil {
		t.Fatal(err)
	}
	if got, err := a.takeOAuthFlow(t.Context(), "oauth_state", c.Value, "state-1", bind, start.Add(9*time.Minute+59*time.Second)); err != nil || got.State != "state-1" {
		t.Fatal("a sealed state was refused before it expired:", err)
	}
	var failure *stateFailure
	if _, err := a.takeOAuthFlow(t.Context(), "oauth_state", c.Value, "state-1", bind, start.Add(10*time.Minute+time.Second)); !errors.As(err, &failure) || failure.code != "state_mismatch" {
		t.Fatal("an expired sealed state answered", err)
	}
}
