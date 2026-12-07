package goapi_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlite"
	"github.com/Plain-Org/plain-auth/client"
	"golang.org/x/oauth2"
)

// A provider's Resolve reads raw fields of the standard code exchange's
// token response through the token's Extra, such as a provider user ID.
func TestOAuthRawTokenFields(t *testing.T) {
	tokens := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"a","token_type":"Bearer","expires_in":3600,"provider_user_id":"u-1","custom_provider_field":"x"}`))
	}))
	defer tokens.Close()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var custom any
	provider := auth.OAuthProvider{
		Config:     oauth2.Config{ClientID: "raw", ClientSecret: "raw-secret", Endpoint: oauth2.Endpoint{AuthURL: "https://id.example/authorize", TokenURL: tokens.URL + "/token"}},
		HTTPClient: tokens.Client(),
		Resolve: func(_ context.Context, token *oauth2.Token, _ string) (auth.OAuthProfile, error) {
			custom = token.Extra("custom_provider_field")
			subject, _ := token.Extra("provider_user_id").(string)
			return auth.OAuthProfile{Subject: subject, Email: "raw@example.org", Name: "Raw", EmailVerified: true}, nil
		},
	}
	app := httptest.NewUnstartedServer(nil)
	base := "http://" + app.Listener.Addr().String()
	api, err := auth.New(auth.Options{Store: store, BaseURL: base, Secret: strings.Repeat("s", 32), RateLimit: new(bool), SocialProviders: map[string]auth.OAuthProvider{"raw": provider}})
	if err != nil {
		t.Fatal(err)
	}
	app.Config.Handler = api
	app.Start()
	defer app.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c, err := client.New(base, browser)
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.SignInSocial(t.Context(), client.SocialSignInRequest{Provider: "raw", DisableRedirect: true, CallbackURL: "/signed-in"})
	if err != nil || out.URL == "" {
		t.Fatal(out, err)
	}
	idp, err := url.Parse(out.URL)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := url.Parse(idp.Query().Get("redirect_uri"))
	if err != nil {
		t.Fatal(err)
	}
	cb.RawQuery = url.Values{"code": {"grant"}, "state": {idp.Query().Get("state")}}.Encode()
	response, err := browser.Get(cb.String())
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if next, err := response.Location(); err != nil || response.StatusCode != 302 || next.Path != "/signed-in" {
		t.Fatal("the sign-in did not finish", response.StatusCode, next, err)
	}
	if custom != "x" {
		t.Fatalf("Resolve read custom_provider_field %v", custom)
	}
	accounts, err := c.ListAccounts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, account := range accounts {
		found = found || account.ProviderID == "raw" && account.AccountID == "u-1"
	}
	if !found {
		t.Fatalf("no account with the provider user ID from the token response: %+v", accounts)
	}
}
