package providers

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/internal/httporigin"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OpenIDConnect discovers an operator-configured issuer and its rotating
// signing keys. Register the result under a stable SocialProviders name.
// Its ID tokens must contain a subject and a matching nonce. In a browser
// sign-in without GetUserInfo, a token without an email is completed from
// the discovered UserInfo endpoint when the subjects match; a directly
// submitted ID token must carry an email.
func OpenIDConnect(ctx context.Context, issuer, clientID, clientSecret string) (authn.OAuthProvider, error) {
	return OpenIDConnectWithOptions(ctx, OpenIDConnectOptions{Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret})
}

// OpenIDConnectOptions configures OpenIDConnectWithOptions.
type OpenIDConnectOptions struct {
	Issuer, ClientID, ClientSecret string
	// DiscoveryHeaders are sent with the discovery request, and with signing
	// key requests to the issuer's origin, such as Epic's Epic-Client-ID.
	// Discovery follows no redirects.
	DiscoveryHeaders http.Header
	// DisableNonceBinding sends no nonce on browser sign-in and accepts an
	// ID token without one, for a provider that does not echo it. That
	// removes ID token replay protection from browser sign-in; a directly
	// submitted ID token still needs its nonce.
	DisableNonceBinding bool
	// GetUserInfo replaces the profile after the ID token is verified, and
	// the built-in UserInfo read, as another runtime's getUserInfo does for
	// a discovered provider. In the
	// browser flow it receives the token response; for a directly submitted
	// ID token, a token holding only the id_token extra. A returned Subject
	// other than the verified one fails the sign-in, and an empty Subject
	// takes the verified one, so the account always binds to the verified
	// sub.
	GetUserInfo func(ctx context.Context, token *oauth2.Token, verified authn.OAuthProfile) (authn.OAuthProfile, error)
}

// OpenIDConnectWithOptions is OpenIDConnect with discovery headers and
// optional nonce binding.
func OpenIDConnectWithOptions(ctx context.Context, o OpenIDConnectOptions) (authn.OAuthProvider, error) {
	var zero authn.OAuthProvider
	issuerURL, err := url.Parse(o.Issuer)
	if err != nil || !secureEndpoint(o.Issuer) || o.ClientID == "" {
		return zero, errors.New("invalid OpenID Connect issuer or client ID")
	}
	headers, err := httporigin.Headers(o.DiscoveryHeaders)
	if err != nil {
		return zero, errors.New("OpenID Connect discovery headers: " + err.Error())
	}
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	discovery := httporigin.WithHeaders(noRedirects(client), httporigin.Canonical(issuerURL), headers)
	discovered, err := oidc.NewProvider(oidc.ClientContext(ctx, discovery), o.Issuer)
	if err != nil {
		return zero, err
	}
	var meta struct {
		Issuer   string `json:"issuer"`
		Keys     string `json:"jwks_uri"`
		Logout   string `json:"end_session_endpoint"`
		UserInfo string `json:"userinfo_endpoint"`
	}
	if err := discovered.Claims(&meta); err != nil {
		return zero, err
	}
	endpoint := discovered.Endpoint()
	if !secureEndpoint(meta.Keys) || !secureEndpoint(endpoint.AuthURL) || !secureEndpoint(endpoint.TokenURL) {
		return zero, errors.New("invalid endpoints in OpenID Connect discovery")
	}
	verifier := discovered.VerifierContext(oidc.ClientContext(context.Background(), discovery), &oidc.Config{ClientID: o.ClientID})
	provider := signedProvider(o.ClientID, o.ClientSecret, endpoint, verifier, client, idTokenRules{profile: standardProfile, optionalCodeNonce: o.DisableNonceBinding})
	provider.OmitNonce = o.DisableNonceBinding
	provider.Issuer = meta.Issuer
	provider.CustomizeAuthorization = requireOpenIDScope
	if secureEndpoint(meta.Logout) {
		provider.EndSessionEndpoint = meta.Logout
	}
	userInfo := ""
	if secureEndpoint(meta.UserInfo) {
		userInfo = meta.UserInfo
	}
	resolve, verify := provider.Resolve, provider.VerifyIDToken
	fetch := noRedirects(client)
	provider.Resolve = func(ctx context.Context, token *oauth2.Token, nonce string) (authn.OAuthProfile, error) {
		profile, err := resolve(ctx, token, nonce)
		if err != nil {
			return profile, err
		}
		if o.GetUserInfo != nil {
			return hostUserInfo(ctx, o.GetUserInfo, token, profile)
		}
		// A verified ID token without an email is completed from the
		// discovered UserInfo endpoint, whose subject must match, as
		// another runtime does. A token response without an ID token has
		// already failed, where another runtime reads UserInfo instead
		// (safety: identity comes from a verified ID token).
		if profile.Email == "" && userInfo != "" && token != nil && token.AccessToken != "" {
			return withUserInfo(ctx, fetch, userInfo, token.AccessToken, profile)
		}
		return profile, nil
	}
	if o.GetUserInfo != nil {
		provider.VerifyIDToken = func(ctx context.Context, raw, nonce string) (authn.OAuthProfile, time.Time, error) {
			profile, exp, err := verify(ctx, raw, nonce)
			if err != nil {
				return profile, exp, err
			}
			profile, err = hostUserInfo(ctx, o.GetUserInfo, (&oauth2.Token{}).WithExtra(map[string]any{"id_token": raw}), profile)
			return profile, exp, err
		}
	}
	return provider, nil
}

// withUserInfo fills an empty email, name and image from the UserInfo
// endpoint, whose subject must be the verified one, and merges its reply
// under the ID token's claims.
func withUserInfo(ctx context.Context, client *http.Client, endpoint, accessToken string, profile authn.OAuthProfile) (authn.OAuthProfile, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return profile, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	reply, err := providerJSON(client, req)
	if err != nil {
		return profile, err
	}
	if reply.text("sub") != profile.Subject {
		return profile, errors.New("OpenID Connect UserInfo subject does not match the ID token")
	}
	if email := reply.text("email"); email != "" {
		profile.Email = email
		verified, _ := reply["email_verified"].(bool)
		profile.EmailVerified = verified || reply.text("email_verified") == "true"
	}
	if profile.Name == "" {
		profile.Name = reply.text("name")
	}
	if picture := reply.text("picture"); profile.Image == nil && picture != "" {
		profile.Image = &picture
	}
	data, _ := profile.Data.(map[string]any)
	merged := map[string]any{}
	for k, v := range reply {
		merged[k] = v
	}
	for k, v := range data {
		merged[k] = v
	}
	profile.Data = merged
	return profile, nil
}

// hostUserInfo runs GetUserInfo after verification and binds its profile
// to the verified subject.
func hostUserInfo(ctx context.Context, get func(context.Context, *oauth2.Token, authn.OAuthProfile) (authn.OAuthProfile, error), token *oauth2.Token, verified authn.OAuthProfile) (authn.OAuthProfile, error) {
	profile, err := get(ctx, token, verified)
	if err != nil {
		return profile, err
	}
	switch profile.Subject {
	case "":
		profile.Subject = verified.Subject
	case verified.Subject:
	default:
		return authn.OAuthProfile{}, errors.New("GetUserInfo returned another subject than the verified ID token")
	}
	return profile, nil
}

// noRedirects returns a copy of c, or of a default client, that does not
// follow redirects. Discovery documents and signing keys must be served at
// their configured URL, so a provider cannot steer these server-side
// requests to another address.
func noRedirects(c *http.Client) *http.Client {
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	copied := *c
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &copied
}

func secureEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()))
}

// requireOpenIDScope asks for openid when the configured and requested
// scopes leave it out, as another runtime does for a discovered provider,
// since its sign-in needs the ID token.
func requireOpenIDScope(u *url.URL) {
	q := u.Query()
	scopes := strings.Fields(q.Get("scope"))
	if slices.Contains(scopes, "openid") {
		return
	}
	q.Set("scope", strings.Join(append([]string{"openid"}, scopes...), " "))
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
}
