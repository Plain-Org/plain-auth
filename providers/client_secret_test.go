package providers

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
)

// Providers whose code exchange needs a client secret refuse to start a
// browser sign-in or link without one, logging why, as in another runtime,
// while a secretless Google configuration still signs in with an ID token.
func TestBrowserSignInNeedsClientSecret(t *testing.T) {
	paybin, err := Paybin("client", "", "")
	if err != nil {
		t.Fatal(err)
	}
	salesforce, err := Salesforce("client", "", SalesforceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	presets := map[string]auth.OAuthProvider{"google": Google("client", ""), "apple": Apple("client", ""), "paybin": paybin, "salesforce": salesforce}
	for _, name := range []string{"atlassian", "facebook"} {
		if presets[name], err = New(name, "client", ""); err != nil {
			t.Fatal(err)
		}
	}
	for name, p := range presets {
		var logs bytes.Buffer
		host := newGenericHost(t, name, p, func(o *auth.Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
		res := host.post("/sign-in/social", `{"provider":"`+name+`","callbackURL":"/done"}`, nil)
		if res.Code != 500 || res.Header().Get("Location") != "" || !strings.Contains(logs.String(), "client secret are required") {
			t.Errorf("%s started a browser sign-in without a client secret: %d %s", name, res.Code, res.Body)
		}
		// With the secret the same preset starts.
		p.Config.ClientSecret = "secret"
		if res := newGenericHost(t, name, p).post("/sign-in/social", `{"provider":"`+name+`","callbackURL":"/done"}`, nil); res.Code != 200 {
			t.Errorf("%s with a client secret answered %d %s", name, res.Code, res.Body)
		}
	}
	// A provider without the requirement, and one whose token endpoint
	// authentication needs no secret, start without one.
	for name, p := range map[string]auth.OAuthProvider{"github": GitHub("client", "")} {
		if res := newGenericHost(t, name, p).post("/sign-in/social", `{"provider":"`+name+`","callbackURL":"/done"}`, nil); res.Code != 200 {
			t.Errorf("%s without a client secret answered %d %s", name, res.Code, res.Body)
		}
	}
	google := Google("client", "")
	google.TokenEndpointAuth = auth.TokenEndpointAuth{Method: auth.TokenAuthNone}
	if res := newGenericHost(t, "google", google).post("/sign-in/social", `{"provider":"google","callbackURL":"/done"}`, nil); res.Code != 200 {
		t.Errorf("Google with public client authentication answered %d %s", res.Code, res.Body)
	}
	server := newGoogleServer(t)
	host := newGenericHost(t, "google", GoogleWithOptions(GoogleOptions{ClientID: "web-client", HTTPClient: server.client()}))
	raw, _ := json.Marshal(map[string]any{"provider": "google", "idToken": map[string]any{"token": server.token("direct"), "nonce": "direct"}})
	if res := host.post("/sign-in/social", string(raw), nil); res.Code != 200 {
		t.Fatal("a secretless Google configuration refused an ID token:", res.Code, res.Body)
	}
}
