# Published package interfaces

[Feature index](README.md)

Each row tracks the behavior exposed by a published entry point. The Go implementation can provide that behavior through a native package, HTTP endpoint or client integration. The [maintainer catalog](../../conformance/reference.json) records exact package coordinates, source files, runtime conditions and named exports. The checks below link to tested behavior.

## API keys

- [ ] API keys
  - [ ] Default interface (`.`)
    - [x] Issue a user-owned key and return its secret to the official client ([test](../../conformance/core.test.mjs#L957))
    - [x] Issue a key whose reference identifies the caller’s organization ([test](../../conformance/core.test.mjs#L1060))
    - [x] Refuse every invalid create body with its error-table status, code and message, organization keys included, on three SQL engines ([test](../../adapters/sqlstore/apikey_errors_test.go#L68))
    - [x] Refuse a signed-out create with 401 UNAUTHORIZED_SESSION on both runtimes ([test](../../conformance/core.test.mjs#L1330))
  - [ ] Client integration (`./client`)
    - [x] Create, retrieve, update, list and revoke user-owned keys with the official client ([test](../../conformance/core.test.mjs#L957))
    - [x] Manage organization keys alongside separately authenticated automation clients ([test](../../conformance/core.test.mjs#L1039))
    - [x] Answer the released client's expired-key purge with 404 on both runtimes, because that call is for server code only ([test](../../conformance/core.test.mjs#L1334))
  - Configuration and result types (`./types`) — *not applicable: JavaScript only*

## Authentication server and framework bindings

- [ ] Authentication server and framework bindings
  - [ ] Default interface (`.`)
    - [x] Create a password account and return a usable session token on SQLite ([test](../../conformance/core.test.mjs#L198))
    - [x] Apply configured email-verification gates ([test](../../conformance/goapi/account_lifecycle_test.go#L15))
    - [x] Keep callback failures private and honor cancellation while password operations are queued ([test](../../conformance/goapi/password_codec_test.go#L15))
    - [x] Keep failed version lookup retryable and issue a snapshot only for the stored ordinary profile ([test](../../session_cache_version_test.go#L147))
    - [x] Keep private duplicate observers and password recovery independent of cache version callbacks until a real session is issued ([test](../../client/session_cache_version_test.go#L88))
    - [x] Round-trip configured profile values, private inputs, required fields and server-owned signup defaults on shared SQLite ([test](../../conformance/user-fields.mjs#L32))
    - [x] Keep another account’s profile and hidden inputs out of protected duplicate signup and verification output ([test](../../adapters/sqlstore/user_fields_test.go#L264))
    - [x] ValidateUserInfo refuses an email sign-up with a 403, or with the private duplicate answer in protected mode ([test](../../conformance/goapi/user_validation_test.go#L64))
    - [x] Sign-up answers VALIDATION_ERROR for an address outside the reference format, refuses a value for a plugin's own user field with FIELD_NOT_ALLOWED and gives a defaulted one its default ([test](../../conformance/goapi/credential_contract_test.go#L100))
    - [x] Produce the same sign-up, session, sign-in, failed sign-in and sign-out responses as another runtime through the released client ([test](../../conformance/core.test.mjs#L216))
    - [x] Return the signed-in user and session with the default seven-day lifetime ([test](../../conformance/core.test.mjs#L200))
    - [x] Support the sliding session window, deferred writes and expiration ([test](../../session_refresh_test.go#L46))
    - [x] Expose the application credential type and keep the presented key out of browser session lookup ([test](../../adapters/sqlstore/apikey_session_test.go#L215))
    - [x] Compare ordinary GET and deferred POST without the projection on both runtimes ([test](../../conformance/custom-session-contract.mjs#L113))
    - [x] Force live reads on request and preserve the exact signed cache deadline while a browser view remains cacheable ([test](../../session_cache_compact_test.go#L135))
    - [x] Retain live JWT issuance, protected session checks and administrative controls after a physical schema migration on another node ([test](../../adapters/sqlstore/session_cache_test.go#L135))
    - [x] Compare deferred GET and POST cache hits, forced store reads and independent renewal flags on both runtimes ([test](../../conformance/session-cache-compact.mjs#L138))
    - [x] Use live authorization on independently opened JWT and administration nodes for signed or encrypted session views ([test](../../adapters/sqlstore/session_cache_test.go#L20))
    - [x] Read configured user fields under their logical names and keep hidden storage values out of session views ([test](../../adapters/sqlstore/user_fields_test.go#L47))
    - [x] Renew the session in its sliding window, defer or disable renewal by option, query or browser-only login, and clear revoked or expired sessions ([test](../../session_refresh_test.go#L48))
    - [x] With a custom session view on both runtimes, get-session answers null without a session and 404 to POST, sends no-store and no-cache over the view's own cache headers while keeping its other headers and partitioned cookies, renews the session cookie unless disableRefresh has a non-empty value (deferred refresh reports needsRefresh instead) and still renews with disableCookieCache, clears stale session data cookies, hides projection and storage failures behind a 500, and clears the cookie of a revoked session ([test](../../conformance/custom-session-contract.mjs#L45))
  - Minimal server initialization (`./minimal`) — *not applicable: JavaScript only*
  - [ ] Social provider registration and profiles (`./social-providers`)
    - [x] Verify the signature and claims of a Google ID token against a test issuer ([test](../../providers/providers_test.go#L19))
    - [x] Refuse to start a Google browser sign-in without a client secret, logging why, and start it with one ([test](../../providers/client_secret_test.go#L36))
    - [x] A Google configuration without a client secret still signs in with a directly submitted ID token ([test](../../providers/client_secret_test.go#L60))
  - [ ] Client integration (`./client`)
    - [x] Use the typed, cookie-backed client for signup, login and session management ([test](../../client/client_test.go#L23))
    - [x] Preserve caller cancellation and HTTP error status ([test](../../client/client_test.go#L113))
    - [x] Manage accounts, recover passwords and verify authenticator and backup codes using a native client ([test](../../client/account_test.go#L21))
    - [x] Switch and revoke remembered accounts through the typed client over TLS ([test](../../plugins/multisession/multisession_test.go#L97))
    - [x] Use typed client methods for all nine team endpoints over HTTP ([test](../../adapters/sqlstore/organization_teams_test.go#L101))
    - [x] Manage and revoke administrative sessions through the typed cookie-backed client ([test](../../adapters/sqlstore/admin_test.go#L21))
    - [x] Use the typed client to register, sign in, rename a public handle and query availability ([test](../../adapters/sqlstore/username_test.go#L25))
    - [x] A machine client requests a device code and polls for its token while a browser client verifies, approves or denies it; OAuth errors reach the caller and the token response sets no browser cookies ([test](../../client/deviceauthorization_test.go#L19))
    - [x] The typed client reads the JWKS anonymously, is refused a JWT without a session and receives one after sign-up ([test](../../client/jwt_test.go#L16))
    - [x] The typed client sends, checks and verifies email codes, signs in with one into its cookie jar, resets a password with a code once and requests an email-change code ([test](../../client/emailotp_test.go#L17))
    - [x] The typed client requests a magic link whose sender gets body-free request metadata, verifies it into its cookie jar, and a second verification fails ([test](../../client/magiclink_test.go#L18))
    - [x] One typed client generates a one-time token for its session, another redeems it once and keeps the bound cookie, and a second verification fails ([test](../../client/onetimetoken_test.go#L17))
    - [x] The typed client enables a delivered second factor, sends and verifies its code during sign-in, and keeps the remembered-browser grant in its cookie jar ([test](../../client/twofactor_delivery_test.go#L17))
    - [x] The typed client's anonymous sign-in refuses an invalid generated guest email, then signs a guest in with the default name, and signing up ends the guest session ([test](../../client/anonymous_test.go#L19))
    - [x] WithBearerToken sends a signed bearer credential without cookies, keeps bearer and cookie identities apart, and refuses a revoked or malformed bearer ([test](../../client/bearer_test.go#L16))
    - [x] The client's Do sends a map and decodes into a struct, a supplied client's jar holds the session, and a canceled context stops a call ([test](../../client/client_test.go#L186))
  - Client-side plugin registration (`./client/plugins`) — *not applicable: JavaScript only*
  - Configuration and result types (`./types`) — *not applicable: JavaScript only*
  - [ ] Cryptographic functions (`./crypto`)
    - [x] Accept a password hashed by another runtime's hashPassword at sign-in, then replace it on password change ([test](../../conformance/email-password-options.mjs#L57))
  - [ ] Session cookie handling (`./cookies`)
    - [x] Sign a session cookie exactly like another runtime's fixture and read that runtime's signed cookie back ([test](../../cookies_test.go#L12))
  - Cookie parsing and serialization (`./cookies/utils`) — *not applicable: JavaScript only*
  - [ ] OAuth protocol operations (`./oauth2`)
    - [x] Send an S256 PKCE challenge, exchange the code with the matching verifier and refresh tokens for a public client without a secret ([test](../../providers/provider_flows_test.go#L196))
  - React client hooks (`./react`) — *not applicable: JavaScript only*
  - Solid client bindings (`./solid`) — *not applicable: JavaScript only*
  - Lynx client bindings (`./lynx`) — *not applicable: JavaScript only*
  - [ ] Authentication test fixtures (`./test`)
    - [x] Build a test server from application options on four stores, save a fixture user, sign it in with headers and cookies another instance accepts, and delete it with its sessions ([test](../../authtest/server_test.go#L23))
  - [ ] Programmatic API (`./api`)
    - [x] Call sign-up and sign-in from Go code with email verification gating, duplicate-safe registration, typed API error codes, disabled sign-up and no automatic sign-in ([test](../../conformance/goapi/account_lifecycle_test.go#L15))
  - [ ] Database interfaces (`./db`)
    - [x] Create the default user, session, account and verification schema identical to another runtime's migration, unchanged on a repeated run ([test](../../conformance/schema.test.mjs#L37))
  - Vue client bindings (`./vue`) — *not applicable: JavaScript only*
  - Plugin registration (`./plugins`) — *not applicable: JavaScript only*
  - SvelteKit request handling (`./svelte-kit`) — *not applicable: JavaScript only*
  - SolidStart request handling (`./solid-start`) — *not applicable: JavaScript only*
  - Svelte client bindings (`./svelte`) — *not applicable: JavaScript only*
  - Next.js request handling (`./next-js`) — *not applicable: JavaScript only*
  - TanStack Start request handling (`./tanstack-start`) — *not applicable: JavaScript only*
  - TanStack Start for Solid (`./tanstack-start/solid`) — *not applicable: JavaScript only*
  - Node host integration (`./node`) — *not applicable: JavaScript only*
  - [ ] Database adapter contract (`./db/adapter`)
    - [x] Pass the store contract, including a full sign-in flow, on SQLite, PostgreSQL and MySQL stores opened by dialect name ([test](../../adapters/sqlstore/storetest_test.go#L17))
  - [ ] Minimal database adapter contract (`./db/adapter/minimal`)
    - [x] Run sign-up, sign-in, revocation and sign-out through plainauth.New on a store that implements only the core interface ([test](../../storetest/minimal_test.go#L112))
  - [ ] Schema discovery and migration (`./db/migration`)
    - [x] Emit SQL DDL for SQLite, PostgreSQL and MySQL to standard output ([test](../../cmd/authctl/main_test.go#L29))
    - [x] Compare every base-profile combination and independent SCIM profile witnesses across all three dialects ([test](../../conformance/schema.test.mjs#L106))
    - [x] Prove SCIM adds exactly seven disjoint tables and preserves every preexisting schema statement ([test](../../conformance/schema.test.mjs#L169))
    - [x] Generate the optional Polar checkout and delivery tables on every SQL dialect ([test](../../cmd/authctl/main_test.go#L84))
    - [x] Emit physical columns from a JSON field definition for each supported SQL dialect ([test](../../cmd/authctl/session_fields_test.go#L13))
    - [x] Generate the selected plugin schema with independent user and session JSON declarations on all three dialects ([test](../../cmd/authctl/user_fields_test.go#L112))
    - [x] Generate the configured wallet model alongside user and session fields from one portable JSON declaration ([test](../../cmd/authctl/wallet_schema_test.go#L124))
    - [x] Generate typed date columns for both models on each SQL dialect and reject invalid static timestamps ([test](../../cmd/authctl/user_fields_test.go#L206))
    - [x] The Go schema generator behind authctl generate prints the same DDL as the other runtime for every verified plugin combination on three dialects, and the authctl binary prints that DDL for no plugin or a single plugin ([test](../../conformance/schema.test.mjs#L106))
  - Adapter binding for prisma (`./adapters/prisma`) — *not applicable: JavaScript only*
  - Adapter binding for drizzle (`./adapters/drizzle`) — *not applicable: JavaScript only*
  - [ ] Adapter binding for mongodb (`./adapters/mongodb`)
  - [ ] Adapter binding for memory (`./adapters/memory`)
    - [x] Pass the store contract, including its account and session refresh groups, with the in-memory store ([test](../../adapters/memory/storetest_test.go#L13))
  - [ ] Database adapter selection (`./adapters`)
    - [x] Check a custom map-backed store against the exported store contract, including sign-up, sign-in, revocation and sign-out ([test](../../storetest/minimal_test.go#L112))
  - [ ] Plugin interface for access (`./plugins/access`)
    - [x] Check all or any requested actions across resources and reject empty or ungranted requests ([test](../../plugins/access/access_test.go#L13))
    - [x] Compare nested permission decisions with the pinned client using the same test cases ([test](../../conformance/access.test.mjs#L6))
    - [x] A role reports a copy of its grants that a new role can extend without changing the original ([test](../../plugins/access/access_test.go#L74))
  - [ ] Plugin interface for admin (`./plugins/admin`)
    - [x] Create, get, list, update, ban, unban, set passwords for, impersonate and remove users, check permissions, and list or revoke their sessions under configured roles on three SQL engines ([test](../../adapters/sqlstore/admin_test.go#L21))
  - [x] Plugin interface for admin permissions (`./plugins/admin/access`) ([test](../../plugins/admin/admin_test.go#L42))
    - [x] Expose the default administrative statements and the built-in admin and user roles as copies that custom roles can extend ([test](../../plugins/admin/admin_test.go#L42))
  - [ ] Plugin interface for anonymous (`./plugins/anonymous`)
    - [x] Sign a guest in, refuse a repeat guest sign-in, upgrade by sign-up and delete a guest through the released client on both runtimes ([test](../../conformance/core.test.mjs#L878))
  - [x] Plugin interface for bearer (`./plugins/bearer`) ([test](../../conformance/core.test.mjs#L1394))
    - [x] Issue, read and revoke bearer sessions with and without required signatures like another runtime ([test](../../conformance/core.test.mjs#L1394))
  - [ ] Plugin interface for captcha (`./plugins/captcha`)
    - [x] Verify reCAPTCHA, Turnstile, hCaptcha and CaptchaFox tokens in each provider's request format and answer failures with the recorded status, code and message ([test](../../plugins/captcha/captcha_test.go#L53))
  - [ ] Plugin interface for custom session (`./plugins/custom-session`)
    - [x] Replace the get-session response with an application projection, keep refresh cookies, return null when signed out and hide callback failures ([test](../../plugins/customsession/customsession_test.go#L18))
  - [ ] Plugin interface for email otp (`./plugins/email-otp`)
    - [x] Deliver and verify email codes for sign-in, verification and password reset, with retry limits, resends and single use, on three SQL engines ([test](../../adapters/sqlstore/emailotp_test.go#L24))
  - [ ] Plugin interface for generic oauth (`./plugins/generic-oauth`)
    - [x] Sign in through a hand-configured OAuth provider with its own endpoints, PKCE and a nonce through the social sign-in and callback routes ([test](../../conformance/goapi/oauth_test.go#L21))
  - [ ] Plugin interface for jwt (`./plugins/jwt`)
    - [x] Issue and independently verify signed tokens, publish keys at a configured path, rotate keys, honor the header switch and custom payloads, and stop issuing once the session is revoked on three SQL engines ([test](../../adapters/sqlstore/jwt_test.go#L32))
  - [ ] Plugin interface for haveibeenpwned (`./plugins/haveibeenpwned`)
    - [x] Refuse breached passwords at registration, password change, recovery and administration with the default range checks on both runtimes ([test](../../conformance/password-screening.mjs#L24))
  - [ ] Plugin interface for magic link (`./plugins/magic-link`)
    - [x] Mail a sign-in link, verify it once into a session, create or promote the mailbox owner and refuse untrusted callbacks on three SQL engines ([test](../../adapters/sqlstore/magiclink_test.go#L23))
  - [ ] Plugin interface for multi session (`./plugins/multi-session`)
    - [x] Remember, list, switch, revoke and sign out accounts per browser through the released client on both runtimes ([test](../../conformance/core.test.mjs#L626))
  - [x] Plugin interface for oauth proxy (`./plugins/oauth-proxy`) ([test](../../adapters/sqlstore/oauth_proxy_test.go#L46))
    - [x] Initialize the Go plugin and complete a browser-bound authorization across separate stores ([test](../../adapters/sqlstore/oauth_proxy_test.go#L46))
  - [ ] Plugin interface for organization (`./plugins/organization`)
    - [x] Create an organization with its owner, set and list active organizations, and invite, resend and accept members with role checks ([test](../../plugins/organization/organization_test.go#L30))
  - [ ] Plugin interface for organization permissions (`./plugins/organization/access`)
    - [x] Expose the default organization statements and the owner, admin and member roles as copies that custom roles can extend ([test](../../plugins/organization/default_roles_test.go#L14))
  - [ ] Plugin interface for one time token (`./plugins/one-time-token`)
    - [x] Generate and redeem single-use session transfer tokens with the released client's guards, deadlines and cookies on both runtimes ([test](../../conformance/core.test.mjs#L1829))
  - [ ] Plugin interface for one tap (`./plugins/one-tap`)
    - [x] Verify a Google ID token bound to a host-issued nonce and browser cookie, issue the owner's session once, keep the owner by subject, and refuse invalid claims, hosted-domain mismatches, personal accounts and disabled sign-ups on three SQL engines ([test](../../adapters/sqlstore/onetap_test.go#L28))
  - [ ] Plugin interface for open api (`./plugins/open-api`)
    - [x] Generate the mounted schema with enabled core, plugin and custom routes, credential alternatives, required fields, error responses and public models, leaving out disabled routes and private fields ([test](../../plugins/openapi/openapi_test.go#L76))
  - [ ] Plugin interface for phone number (`./plugins/phone-number`)
    - [x] Deliver phone codes, consume each once across instances with attempt limits, expiry and purpose separation, and refuse invalid numbers on memory and three SQL engines ([test](../../adapters/sqlstore/phone_test.go#L54))
  - [ ] Plugin interface for two factor (`./plugins/two-factor`)
    - [x] Enroll an authenticator, require and verify the second factor at sign-in, regenerate backup codes and disable the factor across separate instances on three SQL engines ([test](../../adapters/sqlstore/twofactor_test.go#L26))
  - [ ] Plugin interface for username (`./plugins/username`)
    - [x] Register, sign in by username, check availability, rename and clear usernames with display names across four stores ([test](../../adapters/sqlstore/username_test.go#L25))
  - [ ] Plugin interface for siwe (`./plugins/siwe`)
    - [x] Issue a wallet nonce, verify the signed message into one session, link chains, and unlink and delete wallets on three SQL engines ([test](../../adapters/sqlstore/siwe_test.go#L50))
  - [ ] Plugin interface for device authorization (`./plugins/device-authorization`)
    - [x] Issue device and user codes, let the signed-in owner verify, approve or deny them, and poll for a non-cacheable token on three SQL engines ([test](../../adapters/sqlstore/deviceauthorization_test.go#L20))

## Client ID metadata documents

- [ ] Client ID metadata documents
  - [ ] Default interface (`.`)
    - [x] Resolve OAuth clients from their metadata documents and complete authorization with stored consent, PKCE code exchange, UserInfo and refresh, then refetch documents, authenticate private_key_jwt clients and refuse mismatched documents on three SQL engines ([test](../../adapters/sqlstore/oauth_cimd_test.go#L68))
  - Node host integration (`./node`) — *not applicable: JavaScript only*

## Command-line tools

- [ ] Command-line tools
  - [ ] Programmatic API (`./api`)
    - [x] Generate the same SQL schema as another runtime for every verified plugin combination on three dialects through the Go schema generator ([test](../../conformance/schema.test.mjs#L106))

## Core authentication contracts

- [ ] Core authentication contracts
  - Default interface (`.`) — *not applicable: JavaScript only*
  - [ ] Programmatic API (`./api`)
    - [x] Register a plugin endpoint, dispatch it with request context and response headers, apply origin checks, and refuse duplicate, colliding or invalid registrations ([test](../../conformance/goapi/plugins_test.go#L15))
  - [ ] Request-local execution context (`./async_hooks`)
    - Runtime target node — *not applicable: JavaScript runtime*
    - Runtime target deno — *not applicable: JavaScript runtime*
    - Runtime target bun — *not applicable: JavaScript runtime*
    - Runtime target workerd — *not applicable: JavaScript runtime*
    - Runtime target edge — *not applicable: JavaScript runtime*
    - Runtime target browser — *not applicable: JavaScript runtime*
  - Authentication context (`./context`) — *not applicable: JavaScript only*
  - [ ] Environment configuration (`./env`)
    - [x] Ignore unrelated host settings when resolving the signing key, public URL, origins and runtime mode ([test](../../env_test.go#L46))
    - [x] Resolve public URL and mount path from explicit options and process settings ([test](../../env_test.go#L20))
    - [x] Use Options.Secret ahead of AUTH_SECRET when no key list is configured ([test](../../env_test.go#L42))
    - [x] Sign with the configured key list ahead of single secrets and prefer the explicit list ([test](../../env_test.go#L226))
    - [x] Combine configured origins and environment origins for callback validation ([test](../../env_test.go#L34))
    - [x] Sign with the active key and accept cookies from a retained key ([test](../../env_test.go#L80))
    - [x] Accept an email proof signed by a retained key and reject it after retirement ([test](../../env_test.go#L173))
    - [x] Select the production rate limit by default and honor an explicit override ([test](../../env_test.go#L122))
    - [x] Verify startup key selection, mount, trusted origins and client destination in an isolated Go process ([test](../../conformance/env.test.mjs#L10))
    - [x] Resolve the native client destination from an explicit URL or AUTH_URL while ignoring unrelated host settings ([test](../../client/environment_test.go#L17))
    - [x] Protect records with a purpose and an explicitly configured key version ([test](../../twofactor_test.go#L22))
    - [x] With AUTH_ENV=production and no ErrorPage, the default error page at <mount>/error redirects to / with the error code ([test](../../error_page_test.go#L39))
    - [x] In an isolated process, an https AUTH_URL turns rate limiting on, AUTH_ENV=production also sends errors to the site root with their code, another AUTH_ENV value turns limiting off, and NODE_ENV is ignored; with the secret, URL and origin settings this covers the environment ([test](../../conformance/env.test.mjs#L48))
  - [ ] Error representation (`./error`)
    - [x] Answer a failed sign-in with the same status, code and message as another runtime ([test](../../conformance/core.test.mjs#L216))
  - Shared utilities for async (`./utils/async`) — *not applicable: JavaScript only*
  - [x] Shared utilities for db (`./utils/db`) ([test](../../adapters/sqlstore/user_fields_test.go#L113))
    - [x] Leave user fields marked not returned out of the sign-up result while returning the visible fields, on four stores ([test](../../adapters/sqlstore/user_fields_test.go#L113))
  - Shared utilities for deprecate (`./utils/deprecate`) — *not applicable: JavaScript only*
  - [ ] Shared utilities for email (`./utils/email`)
    - [x] Give Reddit, Roblox, TikTok and WeChat profiles without an address the same stable <id>@<provider>.placeholder.invalid email that another runtime produces from the same fixture ([test](../../providers/catalog_test.go#L214))
  - Shared utilities for error codes (`./utils/error-codes`) — *not applicable: JavaScript only*
  - [x] Shared utilities for fetch metadata (`./utils/fetch-metadata`) ([test](../../plugins/oauthprovider/browser_navigation_test.go#L37))
    - [x] A request with Sec-Fetch-Mode: cors is a fetch, whatever it accepts: the registered redirect answers it with JSON, end-session never treats it as a navigation, and a continued authorization answers it with JSON, while a navigation or an HTML Accept gets the page or the 302 ([test](../../plugins/oauthprovider/browser_navigation_test.go#L37))
    - [x] EndpointContext.RegisteredOAuthRedirect answers a cors fetch or a JSON Accept with the URL as JSON, without caching or a referrer, and a navigation with a 302 ([test](../../plugin_redirect_test.go#L33))
  - [ ] Shared utilities for host (`./utils/host`)
    - [x] Treat only public names and addresses as public hosts, refusing loopback names and addresses, cloud metadata and internal names, and private, link-local or documentation addresses ([test](../../internal/publicnet/host_test.go#L15))
  - [ ] Shared utilities for id (`./utils/id`)
  - [ ] Shared utilities for ip (`./utils/ip`)
    - [x] Resolve the client address through trusted proxy chains, ignore forwarded headers from an untrusted peer, unmap IPv4-mapped addresses, fail closed on malformed hops, mask IPv6 rate-limit keys to the configured prefix and refuse invalid proxy prefixes or header names ([test](../../ip_test.go#L32))
  - Shared utilities for is api error (`./utils/is-api-error`) — *not applicable: JavaScript only*
  - Shared utilities for json (`./utils/json`) — *not applicable: JavaScript only*
  - [ ] Shared utilities for redirect uri (`./utils/redirect-uri`)
    - [x] Accept HTTPS redirect URIs, and for native clients loopback HTTP and reverse-domain or host-bearing private-use schemes; refuse script schemes, fragments, bare custom authorities, reserved schemes, credentials and non-loopback HTTP ([test](../../plugins/oauthprovider/registration_test.go#L44))
  - [ ] Shared utilities for state (`./utils/state`)
    - [x] Keep database-backed OAuth states as oauth-state verification rows (another runtime keys them auth-state:<state>), refuse an expired one and sweep expired rows on a later write ([test](../../adapters/sqlstore/verification_cleanup_test.go#L85))
  - Shared utilities for string (`./utils/string`) — *not applicable: JavaScript only*
  - [ ] Shared utilities for url (`./utils/url`)
    - [x] Add query parameters to absolute, root-relative and custom-scheme deep links before any fragment, keeping existing parameters ([test](../../internal/httporigin/query_test.go#L19))
  - [ ] Social provider registration and profiles (`./social-providers`)
    - [x] Complete each catalog provider's browser sign-in and map its profile to the user that another runtime produces from the same fixture ([test](../../providers/catalog_test.go#L21))
  - [ ] Database interfaces (`./db`)
    - [x] Migrate a fresh and a repeated Go SQLite database to exactly the default tables, columns, indexes and foreign keys that another runtime creates ([test](../../conformance/schema.test.mjs#L55))
  - [ ] Underlying database operations (`./db/internal`)
    - [x] Report a selected plugin's missing column as a JSON schema finding and exit with status 1 ([test](../../cmd/authctl/check_test.go#L98))
  - Database adapter contract (`./db/adapter`) — *not applicable: JavaScript only*
  - [ ] OAuth protocol operations (`./oauth2`)
    - [x] Send each catalog provider's authorization URL, scopes, extra parameters and PKCE challenge as another runtime does, then exchange the code ([test](../../providers/catalog_test.go#L164))
  - [ ] Underlying OAuth operations (`./oauth2/internal`)
    - [x] Verify a Google ID token against its signing key, accepting the bare issuer form, and refuse a wrong issuer, audience or nonce ([test](../../providers/providers_test.go#L48))
  - [ ] Instrumentation and tracing (`./instrumentation`)
    - Runtime target workerd — *not applicable: JavaScript runtime*
    - Runtime target edge — *not applicable: JavaScript runtime*
    - Runtime target browser — *not applicable: JavaScript runtime*
    - Runtime target node — *not applicable: JavaScript runtime*
    - Runtime target deno — *not applicable: JavaScript runtime*
    - Runtime target bun — *not applicable: JavaScript runtime*
    - Runtime target import — *not applicable: JavaScript runtime*

## Drizzle adapter

- Drizzle adapter — *not applicable: JavaScript only*
  - Default interface (`.`)
  - Relations v2 (`./relations-v2`)

## Electron integration

- [ ] Electron integration
  - [ ] Default interface (`.`)
  - Client integration (`./client`) — *not applicable: JavaScript only*
  - Browser-to-desktop proxy (`./proxy`) — *not applicable: JavaScript only*
  - Renderer preload bridge (`./preload`) — *not applicable: JavaScript only*
  - Desktop credential storage (`./storage`) — *not applicable: JavaScript only*

## Expo integration

- [ ] Expo integration
  - [ ] Default interface (`.`)
  - Client integration (`./client`) — *not applicable: JavaScript only*
  - Plugin registration (`./plugins`) — *not applicable: JavaScript only*

## Localization

- [ ] Localization
  - [ ] Default interface (`.`)
    - [x] Read translated errors through real HTTP on both runtimes ([test](../../conformance/i18n-contract.mjs#L26))
    - [x] Refuse to install without a translation dictionary ([test](../../plugins/i18n/i18n_test.go#L86))
    - [x] Translate a coded OAuth error and leave an uncoded rate-limit response unchanged ([test](../../plugins/i18n/i18n_test.go#L235))
    - [x] Configure dictionaries, fallback locale, detection order, cookie name, profile field and locale callback together and get the same translations on both runtimes ([test](../../conformance/i18n-contract.mjs#L15))
  - [ ] Client integration (`./client`)
    - [x] Read the translated message, original message, stable code and HTTP status through the published browser client ([test](../../conformance/i18n-contract.mjs#L26))
  - [x] Bundled locale dictionaries (`./locales`) ([test](../../conformance/i18n-contract.mjs#L9))
    - [x] Embed all 22 bundled locale dictionaries with every message matching the pinned package ([test](../../conformance/i18n-contract.mjs#L9))

## Kysely adapter

- Kysely adapter — *not applicable: JavaScript only*
  - Default interface (`.`)
  - Node SQLite dialect (`./node-sqlite-dialect`)

## Model Context Protocol

- [ ] Model Context Protocol
  - [ ] Default interface (`.`)
    - [x] Protect an MCP route with the same challenges, expose header, content type and JSON-RPC body as another runtime for missing, foreign, expired, under-scoped and DPoP-bound tokens ([test](../../conformance/mcp.mjs#L38))

## In-memory adapter

- [ ] In-memory adapter
  - [ ] Default interface (`.`)
    - [x] Pass the exported store contract, with its account and session refresh groups, on the in-memory store ([test](../../adapters/memory/storetest_test.go#L14))

## MongoDB adapter

- [ ] MongoDB adapter
  - [ ] Default interface (`.`)

## OAuth authorization server

- [ ] OAuth authorization server
  - [ ] Default interface (`.`)
    - [x] Redeem a PKCE authorization code once on a database shared with another runtime, refuse a wrong verifier, redirect URI or client, introspect the issued token at the peer and revoke it when the code is replayed ([test](../../conformance/oauth-authorization-code.mjs#L5))
  - [ ] Client integration (`./client`)
    - [x] Carry a signed authorization query through the Go client's email sign-up to the code redirect, and through sign-in past a second factor ([test](../../adapters/sqlstore/oauth_browser_login_test.go#L95))
  - [ ] Protected resource client (`./resource-client`)
    - [x] Protect a route with the resource verifier, answering missing, failed, DPoP-bound and under-scoped requests with the same challenges, expose header and bodies as another runtime's resource client ([test](../../conformance/resource-verifier.mjs#L168))
  - [ ] Low-level protocol operations (`./internal`)
    - [x] Register a discovered client's metadata document under the registration rules, refusing back-channel targets, shared secrets, another source's client, unknown scopes and untrusted jwks_uri origins ([test](../../plugins/oauthprovider/client_discovery_test.go#L51))

## Passkeys

- [ ] Passkeys
  - [ ] Default interface (`.`)
    - [x] List only credentials owned by the authenticated account ([test](../../adapters/sqlstore/passkey_test.go#L327))
    - [x] List the signed-in owner's passkey with its stored signature counter ([test](../../adapters/sqlstore/passkey_test.go#L338))
    - [x] Register, sign in, list, rename and delete passkeys through the plugin's endpoints on three SQL engines ([test](../../adapters/sqlstore/passkey_test.go#L97))
    - [x] Answer 401 UNAUTHORIZED to a passkey list request without a session, on three SQL engines ([test](../../adapters/sqlstore/passkey_errors_test.go#L262))
  - [ ] Client integration (`./client`)
    - [x] Enroll a passkey without a prior session, creating the account and session, then sign in with that discoverable credential through the published client and a Chrome virtual authenticator on both servers ([test](../../conformance/passkey-first-browser.mjs#L70))

## Prisma adapter

- Prisma adapter — *not applicable: JavaScript only*
  - Default interface (`.`)

## Redis secondary storage

- [ ] Redis secondary storage
  - [x] Default interface (`.`) ([test](../../adapters/redis/sessions_test.go#L22))
    - [x] Store expiring values and enforce distributed rate limits using the optional Redis module ([test](../../adapters/redis/storage_test.go#L299))
    - [x] The Redis module is a SecondaryStorage that keeps sessions for every replica, alongside its distributed rate limits and expiring values ([test](../../adapters/redis/sessions_test.go#L22))

## SCIM provisioning

- [ ] SCIM provisioning
  - [ ] Default interface (`.`)
    - [x] Provision and synchronize directory Users over authenticated SCIM HTTP using compatible SQL records ([test](../../conformance/scim-contract.mjs#L45))
    - [x] Exchange canonical Group and membership records with the reference runtime ([test](../../conformance/scim-contract.mjs#L92))
    - [x] Issue, rotate, authenticate and revoke managed directory credentials from either runtime on shared SQLite ([test](../../conformance/scim-managed.mjs#L13))
    - [x] Retire managed directories across runtimes and retain their canonical status and audit records ([test](../../conformance/core.test.mjs#L1169))

## Single sign-on

- [ ] Single sign-on
  - [ ] Default interface (`.`)
    - [x] Register persisted OIDC providers and read sanitized configuration through the official client on both implementations ([test](../../conformance/sso-providers.mjs#L12))
    - [x] Create reusable enterprise sessions through both browser callback routes while preserving a single linked account ([test](../../conformance/sso-browser.mjs#L43))
    - [x] Require each domain to publish the token and accept split TXT character strings and labeled values ([test](../../conformance/sso-domains.mjs#L98))
  - [x] Client integration (`./client`) ([test](../../conformance/sso-providers.mjs#L80))
    - [x] Register on one runtime and read and list the provider on the other through the published client's GET provider routes ([test](../../conformance/sso-providers.mjs#L80))

## Stripe billing

- [ ] Stripe billing
  - [ ] Default interface (`.`)
    - [x] Reserve an owner-scoped checkout, send the configured recurring price and return the same checkout on retries ([test](../../adapters/sqlstore/subscriptions_test.go#L208))
    - [x] Reuse an existing Stripe customer when starting a monthly subscription ([test](../../adapters/sqlstore/subscriptions_test.go#L345))
    - [x] Match the browser client's session, customer-type and foreign-reference errors before contacting Stripe ([test](../../conformance/stripe-lifecycle-fixture.mjs#L232))
    - [x] Reject a missing plan and a subscription owned by another signed-in user ([test](../../conformance/stripe-lifecycle-fixture.mjs#L214))
    - [x] Open monthly and annual confirmation pages for the owner’s existing subscription and preserve its price until Stripe confirms ([test](../../conformance/stripe-lifecycle-fixture.mjs#L291))
    - [x] Reject pending changes, unsupported recurring items, foreign customers and a session revoked during Stripe’s reply on three SQL engines ([test](../../adapters/sqlstore/stripe_plan_change_test.go#L105))
    - [x] Schedule a configured annual price at the current period boundary with no proration and observe the signed transition through the browser client ([test](../../conformance/stripe-lifecycle-fixture.mjs#L427))
    - [x] Recover lost create, update and release responses, reject competing destinations and preserve custom phases on three SQL engines ([test](../../adapters/sqlstore/stripe_schedules_test.go#L181))
    - [x] Use the active or selected organization for single-seat checkout and keep its Stripe customer separate from personal accounts ([test](../../conformance/stripe-organization-fixture.mjs#L154))
    - [x] Recheck membership and active organization around Stripe responses, recover checkout under a different administrator, and refuse ambiguous customer ownership on three SQL engines ([test](../../adapters/sqlstore/stripe_organization_test.go#L27))
    - [x] Open an annual price confirmation for the selected organization and its existing subscription item ([test](../../adapters/sqlstore/stripe_organization_management_test.go#L171))
    - [x] Schedule a single-seat annual organization plan and reconcile its signed phase transition through the browser client ([test](../../conformance/stripe-lifecycle-fixture.mjs#L507))
    - [x] Reserve an explicit seat quantity, reject a conflicting retry and preserve single-seat reservations from earlier releases ([test](../../adapters/sqlstore/subscriptions_test.go#L292))
    - [x] Verify a five-seat organization purchase and read the eight seats already active when the webhook arrives ([test](../../conformance/stripe-organization-fixture.mjs#L181))
    - [x] Open a hosted confirmation for a quantity-only change and suppress the link if the existing quantity changes concurrently ([test](../../adapters/sqlstore/stripe_plan_change_test.go#L225))
    - [x] Propose one seat when quantity is omitted and keep all five existing seats until the customer confirms ([test](../../conformance/stripe-lifecycle-fixture.mjs#L286))
    - [x] Count organization members for a monthly licensed checkout and ignore the caller’s seat override ([test](../../conformance/stripe-organization-fixture.mjs#L225))
    - [x] Purchase one fixed monthly base unit and a separate licensed unit for each member with the browser client ([test](../../conformance/stripe-organization-fixture.mjs#L223))
    - [x] Bind both price IDs across a lost Checkout response, reject a repriced retry and resume on a second server ([test](../../adapters/sqlstore/stripe_seats_test.go#L267))
    - [x] Pair an annual base and a separate yearly member price through the public client and retain annual terms after membership changes ([test](../../conformance/stripe-organization-fixture.mjs#L221))
    - [x] Charge a single yearly item at the organization member count and synchronize that same item after a member joins or leaves ([test](../../conformance/stripe-organization-fixture.mjs#L219))
    - [x] Buy a configured annual metered price through the browser client and omit the Checkout item quantity even when the caller specifies seats ([test](../../conformance/stripe-organization-fixture.mjs#L297))
    - [x] Retry the original monthly or annual metered purchase across replicas using the native Go client and three SQL engines ([test](../../adapters/sqlstore/stripe_metered_test.go#L130))
    - [x] Leave the database free of an ambiguous purchase if the provider cannot identify the price’s billing mode ([test](../../adapters/sqlstore/stripe_metered_test.go#L118))
    - [x] Buy a licensed base and two fixed metered add-ons for a personal or organization account, sending a quantity only for the base ([test](../../conformance/stripe-organization-fixture.mjs#L291))
    - [x] Replay the exact original add-on basket after a lost Checkout response on independent SQL connections ([test](../../adapters/sqlstore/stripe_addons_test.go#L168))
    - [x] Offer the configured trial only for a new personal or organization billing reference with no trial history across plans ([test](../../conformance/stripe-organization-fixture.mjs#L427))
    - [x] Reuse a verified user's email-matched Stripe customer that no other user owns, through search or a list by email, otherwise create one with the user's email, name and metadata, on three SQL engines ([test](../../adapters/sqlstore/stripe_customer_lookup_test.go#L25))
    - [x] Release a purchase Stripe definitively refused, deleting its unsent row, without asking the policy, and keep one after idempotency or lock failures for a retry with the same key, on three SQL engines ([test](../../adapters/sqlstore/stripe_checkout_release_test.go#L150))
    - [x] Refuse a reservation too large for every SQL store before any row or Stripe write, and store one just under the limit intact, on three SQL engines ([test](../../adapters/sqlstore/stripe_checkout_release_test.go#L231))
    - [x] Send the requested locale and default customer updates to Checkout, and refuse invalid locales and unknown fields before Stripe, on three SQL engines ([test](../../adapters/sqlstore/stripe_checkout_release_test.go#L328))
    - [x] Answer Stripe's Checkout Session with a redirect preference, read it again on a pending retry without a second creation, and store nothing from Stripe, on three SQL engines ([test](../../adapters/sqlstore/stripe_checkout_release_test.go#L503))
    - [x] Answer the same Checkout Session plus redirect through the browser client on both runtimes ([test](../../conformance/stripe-organization-fixture.mjs#L157))
    - [x] Start checkout on the user's sign-up customer and on an organization's own customer, sync an organization rename to its customer and refuse deleting an organization with an active subscription, through the browser client on both runtimes ([test](../../conformance/stripe-organization-fixture.mjs#L504))
  - [ ] Client integration (`./client`)
    - [x] Send restore and billing-portal calls without arguments as POST through the published browser client on both runtimes, where a client without the plugin sends GET ([test](../../conformance/stripe-lifecycle-fixture.mjs#L364))

## Telemetry

- [ ] Telemetry
  - [ ] Default interface (`.`)
    - Runtime target node — *not applicable: JavaScript runtime*

## Adapter and provisioning test utilities

- [ ] Adapter and provisioning test utilities
  - [ ] Database adapter contract tests (`./adapter`)
    - [x] Run the exported store contract kit against the smallest map-backed custom store ([test](../../storetest/minimal_test.go#L113))
  - [ ] SCIM lifecycle test helpers (`./scim`)
