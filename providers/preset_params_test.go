package providers

import (
	"testing"

	auth "github.com/Plain-Org/plain-auth"
)

// Every preset can take a host's authorization parameter with Set, as the
// guide shows, without replacing the map.
func TestPresetsAcceptAuthorizationParams(t *testing.T) {
	must := func(p auth.OAuthProvider, err error) auth.OAuthProvider {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	presets := map[string]auth.OAuthProvider{
		"Apple":            Apple("client", "secret"),
		"AppleWithOptions": must(AppleWithOptions(AppleOptions{ClientID: "client", ClientSecret: "secret"})),
		"Kakao":            Kakao("client", "secret", KakaoOptions{}),
		"GitLab":           must(GitLab("client", "secret", GitLabOptions{})),
		"Salesforce":       must(Salesforce("client", "secret", SalesforceOptions{})),
		"PayPal":           PayPal("client", "secret", PayPalOptions{}),
		"Discord":          Discord("client", "secret", DiscordOptions{}),
		"Dropbox":          Dropbox("client", "secret", DropboxOptions{}),
		"Facebook":         Facebook("client", "secret", FacebookOptions{}),
		"Reddit":           Reddit("client", "secret", RedditOptions{}),
		"Microsoft":        must(Microsoft("client", "secret", MicrosoftOptions{})),
		"Google":           Google("client", "secret"),
		"GitHub":           GitHub("client", "secret"),
		"Cognito":          must(Cognito("client", "secret", CognitoOptions{Domain: "auth.example.org", Region: "us-east-2", UserPoolID: "us-east-2_abcdef"})),
		"Paybin":           must(Paybin("client", "secret", "")),
		"Twitch":           Twitch("client", "secret"),
		"LINE":             LINE("client", "secret"),
	}
	for name := range catalog {
		presets["New("+name+")"] = must(New(name, "client", "secret"))
	}
	for name, p := range presets {
		func() {
			defer func() {
				if recover() != nil {
					t.Errorf("%s: AuthorizationParams.Set panicked", name)
				}
			}()
			p.AuthorizationParams.Set("login_hint", "person@example.org")
		}()
	}
}
