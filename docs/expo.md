# Serve an Expo app

The `plugins/expo` plugin lets a native app built with the released Expo client sign in against a Go server. It copies the app's `Expo-Origin` header into a missing `Origin` header, opens a provider's sign-in page in the app's browser session, and hands the session a browser sign-in creates to the app's deep link. [Tests](../plugins/expo/expo_test.go)

## Install

```go
import "github.com/Plain-Org/plain-auth/plugins/expo"

opts := plainauth.Options{
	// ...
	TrustedOrigins: []string{"myapp://"},
	Plugins:        []plainauth.Plugin{ /* other plugins */ expo.New(expo.Options{})},
}
```

- List the plugin after the other plugins, so its after hook sees the cookies they set.
- Trust the app's scheme. During development, list the Expo Go origin yourself, for example `exp://192.168.*.*:*/**`; nothing is trusted automatically.
- In the app, set the client's `scheme` to the trusted scheme and its `cookiePrefix` to the server's `CookiePrefix` (`authn` by default; with `__Host-x` use `["x", "__Host-x"]`, with `__Secure-x` use `"x"`). Do not rename `oauth_state` through `Options.Cookies`.

## The Origin header

A request without an `Origin` header takes the value of `Expo-Origin`, which must then pass the origin checks like any other origin, so the app's scheme must be trusted even for a first sign-in without cookies. An explicit or `null` `Origin` is never replaced. Repeated `Expo-Origin` values are joined, as another runtime reads them, and so fail the check. `TrustedOriginsForRequest` sees the request before the copy. Set `DisableOriginOverride` to turn the copy off.

## Social sign-in in the app's browser

1. The app posts `/sign-in/social` with a `callbackURL` on its scheme, such as `myapp:///dashboard`. The answer carries the provider's authorization URL and sets the `oauth_state` cookie, which the client stores.
2. The client opens `GET /expo-authorization-proxy?authorizationURL=<url>&oauthState=<cookie value>` in an in-app browser.
3. The proxy plants the state cookie in that browser and redirects to the provider.
4. The provider returns to the callback, which redirects to `myapp:///dashboard?cookie=<Set-Cookie text>`. The client reads the session from the `cookie` parameter. The browser keeps no session of its own.

Both state strategies work, within the flow's ten minutes. Always pass a `callbackURL`, and an app-scheme `errorCallbackURL` too: a state failure before the flow is verified always goes to the HTTPS error page. The deep link is the callback URL as the app sent it, with `cookie` appended to its query, so the client's prefix match on Android finds it.

The in-app browser must hold no session on the auth server. A sign-in the app starts without a session is bound to that state, so a browser that is signed in to a web app on the same server lands on the error page with `state_mismatch`, and the app gets no session. On iOS, pass `webBrowserOptions: { preferEphemeralSession: true }` to the client. Android Custom Tabs share the system browser's cookies, so there, serve web sign-ins from another auth host or have users sign out of the web app first.

The proxy answers 400 `Invalid authorizationURL` unless the URL is HTTPS, has no fragment, carries a `state`, is not on the auth server's own origin, and is on the authorization endpoint (origin and path) of a configured provider that can start a browser sign-in. It answers 400 `Invalid oauthState` unless the value names an unexpired sign-in for that URL's state that the app started without a session, whose callback URLs are on a trusted app scheme. Under the database strategy a finished sign-in no longer qualifies; under the cookie strategy its value stays usable until the flow expires. It sets `Referrer-Policy: no-referrer`, since its query carries the state cookie. Under the database strategy the store must implement `plainauth.OAuthFlowFinder`. Keep proxy query strings out of access logs.

A sign-in the app starts while it holds a session is refused by the proxy: sign out first when `getSession` returns nothing. That includes an anonymous guest's session: a guest's browser sign-in would link the guest into whichever account finishes it, so a guest signs out first, or links with an ID token. Browser link-social is not supported this way; link with an ID token instead. Enterprise SSO authorization URLs are refused.

## Magic links and email verification

A redirect from `/callback/:id`, `/magic-link/verify` or `/verify-email` to a trusted app scheme carries every cookie the response sets in the `cookie` query parameter, as `Set-Cookie` lines joined by `", "`. Redirects to HTTP(S) pages and browser-extension pages are left alone. A browser that opened the link without a session of its own keeps none.

The released client reads `cookie` only from the browser session it opened itself. An app must never sign in from a `cookie` parameter on a deep link the operating system delivers, since any page can open one. For magic links and email verification, prefer claimed HTTPS links that hand the token to the app, which then verifies it through the client without a `callbackURL`.

## Security

- The proxy can plant a state cookie only for an unexpired app sign-in started without a session, not even a guest's, and ending at the app, and the browser keeps no session from it. So it cannot sign a web browser in as someone else, or link someone's guest data into another account, which another runtime leaves as a known gap.
- The session reaches the app in a deep link. Use a unique reverse-domain scheme: any app can claim a custom scheme.

## Differences from another runtime

1. The Expo Go origin is never trusted automatically.
2. The proxy plants only the `oauth_state` cookie, which this library uses under both state strategies, so there is no signed `state` cookie branch.
3. `oauthState` must name an unexpired app sign-in for the URL's state, started without a session, a guest's included (safety: login CSRF, state fixation and guest linking).
4. The authorization URL must be on a provider's authorization endpoint path, not just its origin (safety: open redirect).
5. The browser that finishes a forwarded sign-in keeps no session (safety, and needed for a second sign-in in the same browser), and a browser that already holds a session on the auth server cannot finish one (safety: the state stays bound to the browser's session).
6. Deep links match exact route templates, never the OAuth proxy's completion, and never forward to browser-extension pages.
9. The deep link keeps the callback URL's query byte for byte and appends `cookie`, where another runtime re-encodes the query, so the client's prefix match on Android also finds a callback URL whose query the form encoding would change, such as `?next=/home`.
7. Origins compare in canonical form; user information and non-ASCII hosts are refused.
8. The proxy sets `Referrer-Policy: no-referrer` and is listed in OpenAPI.
