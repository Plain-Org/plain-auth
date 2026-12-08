# Serve an Electron app

The `plugins/electron` plugin lets a desktop app built with the released Electron client sign in against a Go server. The user signs in in the system browser; the sign-in leaves a single-use code that the web page passes to the app's deep link, and the app exchanges the code and its PKCE verifier for a session of its own. [Plugin tests](../plugins/electron/electron_test.go) [Store tests](../adapters/sqlstore/electron_test.go)

## Install

```go
import "github.com/Plain-Org/plain-auth/plugins/electron"

desktop, err := electron.New(electron.Options{})
// handle err
opts := plainauth.Options{
	// ...
	Store:          store, // adapters/sqlstore; the memory store is not supported
	TrustedOrigins: []string{"com.example.app://"},
	Plugins:        []plainauth.Plugin{ /* other plugins */ desktop},
}
```

- List the plugin after the other plugins, so its after hook sees the responses they leave.
- Trust the app's scheme: `com.example.app://` admits the client's `com.example.app:/` Origin. Use a unique reverse-domain scheme.
- In the app, set the Electron client's `cookiePrefix` to the server's `CookiePrefix` (`authn` by default; with `__Secure-x` use `"x"`, with `__Host-x` use `["x", "__Host-x"]`). In the web page, give the proxy client the plugin's `CookiePrefix` and the same `clientID`. Do not rename `session_token` through `Options.Cookies`.

## How the app signs in

1. The app opens the web sign-in page with `client_id`, `state` and `code_challenge`. The page forwards them as the query of its sign-in call, for example `POST /sign-in/email?client_id=electron&state=…&code_challenge=…`, and runs the proxy client's redirect handling.
2. A sign-in that signs the user in at once answers with `electron_authorization_code` and sets the redirect cookie. A sign-in that completes later, through a provider's callback, a magic link, email verification, phone number verification or a second factor, keeps the app's request in the signed `transfer_token` cookie, and the route that completes it in the same browser mints the code, within `CodeExpiresIn`. A social start completes only at its provider's callback: when the callback stops for email verification, no code is minted, and the page can call `transfer-user` once the user has verified.
3. For a social provider, the app can open `GET /electron/init-oauth-proxy?provider=…&client_id=…&state=…&code_challenge=…` directly. A trusted `callbackURL` is followed; without one the flow ends at the base URL's origin, which must run the proxy client's redirect handling.
4. A browser that is already signed in calls `POST /electron/transfer-user` with the app's query.
5. The web page opens the app's deep link with the code, and the app posts `POST /electron/token` with `token`, `state` and `code_verifier`. The session reaches the app through `Set-Cookie`. The browser keeps its own session.

Enterprise SSO and SAML sign-ins do not mint a code; call `transferUser` after them. Their starts, a popup sign-in's and a guest's clear a pending request. An anonymous guest is never handed to the app: `transfer-user` refuses one.

## Endpoints

| Route | Answers |
| --- | --- |
| `POST /electron/token` | 200 `{token, user}`; 400 `VALIDATION_ERROR`, `STATE_MISMATCH`, `MISSING_CODE_CHALLENGE` or `INVALID_CODE_VERIFIER`; 404 `INVALID_TOKEN` for an unknown, expired or spent code or one whose browser session has ended. The code is spent before any check. |
| `GET /electron/init-oauth-proxy` | 302 to the provider; 400 `VALIDATION_ERROR`, `INVALID_CLIENT_ID`, `MISSING_STATE` or `MISSING_PKCE`; 403 for another site's navigation or an untrusted `callbackURL`; 404 `PROVIDER_NOT_FOUND`, or when `/sign-in/social` is disabled. At most three requests per ten seconds. |
| `POST /electron/transfer-user` | 200 `{url, redirect, electron_authorization_code}`; 401 without a session; 403 `OWNER_SESSION_REQUIRED` for an impersonated or API-key session and 403 `ANONYMOUS_USER` for a guest; the same query errors as the proxy route. |

Every route answers with `Cache-Control: no-store`.

## Options

| Field | Default | Meaning |
| --- | --- | --- |
| `ClientID` | `electron` | The `client_id` the app's requests carry. |
| `CodeExpiresIn` | 5 minutes | How long a code lasts, and how long a start that signs no one in yet keeps the app's request. |
| `RedirectCookieExpiresIn` | 2 minutes | How long the web page can read a new code from the redirect cookie. |
| `CookiePrefix` | `authn` | Starts the redirect cookie's name, `CookiePrefix.ClientID`. |

`New` refuses a redirect cookie name that is not a valid cookie name or starts with `__Secure-` or `__Host-`, which the web page could not delete, and a duration under one second.

## Cookies

- `transfer_token` is signed and HTTP-only, with the instance's prefix and attributes; it lasts `CodeExpiresIn` and is expired by any matched response that issues a session. It names the account its start named, by email, username or phone number, or the social provider, and is spent only by a sign-in of that account or a callback from that provider, a second factor proved during a sign-in, and a new session rather than one the browser already had, so on a shared browser another person's sign-in cannot carry a pending request to the app. A username matches the stored one ignoring case; with a custom username normalization that does more, a username sign-in that completes later mints no code. A start that names no account keeps nothing.
- The redirect cookie, `authn.electron` by default, is readable by the web page's script, takes the session cookie's attributes with `Path=/`, and holds base64url JSON `{identifier, state}`. Keep the web page on the auth host: with `CrossSubDomainCookies` the cookie also reaches sibling subdomains for its lifetime.

## Codes and verification hooks

A code is a verification row whose identifier is `electron:` and the code, with a value another runtime reads, so either can redeem a code on a shared database where the other runtime stores verification identifiers plainly, its default; this library cannot read a code another runtime stores under a hashed identifier. Verification create hooks see the kind `electron` with the row ID `electron.RecordID(code)` and the user; delete hooks run on `/electron/token` and need a store with `FindElectronCode`. `StoreVerificationIdentifier` does not cover these rows: a code is useless without its verifier. The memory store keeps no codes.

## Security

- There is no consent step: before `transferUser`, confirm with the user that the app should open as them, and mint codes only for a sign-in the user started.
- Any app can claim a custom scheme. The PKCE verifier stays in the app, a code is single-use and spent before its checks, and it is bound to the browser session that issued it, so signing the browser out cancels pending codes.
- A captcha on `/sign-in/*` does not cover `init-oauth-proxy`, which has its own limit.

## Differences from another runtime

1. `CookiePrefix` defaults to `authn`, durations are `time.Duration`, and `New` returns an error.
2. `init-oauth-proxy` starts the sign-in in process rather than with a request back to the server: start errors keep their status, `/sign-in/social`'s endpoint hooks and captcha do not run, a disabled `/sign-in/social` is honored, and a trusted `callbackURL` is followed (simplicity and safety).
3. Every entry point validates the app's request alike: `client_id` is required on the proxy route, state and challenge must be present, the challenge must be an S256 value, state is at most 256 bytes, and repeated parameters are refused (safety).
4. The request's own valid query wins over a transfer cookie from an earlier start, only routes that finish a start read the cookie and only for the account or provider the start named, a start that names no account keeps nothing, and a start without a valid query, an SSO start, a popup start and a guest's sign-in clear it. A social sign-in that stops for email verification therefore mints no code (safety).
5. A code is bound to the session the response issues, never to one the browser already had (safety).
6. Routes match exact templates and the three two-factor verification routes; `/sign-in/anonymous`, SSO and the OAuth proxy's hops never mint a code, and `transfer-user` refuses a guest (safety).
7. There is no refresh hook for the transfer cookie (simplicity).
8. `transfer-user` requires the account owner's session, and the exchange refuses an impersonated source where the admin schema is installed (safety).
9. The exchange checks the source session and the account and stores the session in one transaction; a banned account is refused and a deleted one answers 404 `INVALID_TOKEN` (safety).
10. State and challenge compare in constant time, and every route answers with `Cache-Control: no-store` (safety).
11. Codes are 26 base32 characters, and exchange body problems are joined in one `VALIDATION_ERROR` (simplicity).
12. Another site's navigation cannot start a sign-in through the proxy route (safety).
