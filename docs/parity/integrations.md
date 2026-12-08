# Framework integrations

[Feature index](README.md)

## Browser Extension Guide

- [ ] Browser Extension Guide
  - Setup & Installations — *not applicable: JavaScript only*
  - Configure tsconfig — *not applicable: JavaScript only*
  - Create the client auth instance — *not applicable: JavaScript only*
  - Configure the manifest — *not applicable: JavaScript only*
  - Bundle your extension — *not applicable: JavaScript only*
  - [x] Configure the server auth instance ([test](../../conformance/goapi/trusted_origins_test.go#L145))
    - [x] A trusted chrome-extension:// origin passes the origin check of a cookie-authenticated request, and an untrusted extension is refused ([test](../../conformance/goapi/trusted_origins_test.go#L145))

## Cloudflare Guide

- [ ] Cloudflare Guide
  - Node.js Compatibility — *not applicable: Cloudflare Workers runtime*
  - Environment Variables — *not applicable: Cloudflare Workers runtime*
  - [x] Client IP ([test](../../conformance/goapi/client_address_test.go#L20))
    - [x] With CF-Connecting-IP listed first in ClientIP.Headers behind a trusted proxy, that header's address becomes the session IP over X-Forwarded-For, a missing or malformed value falls through to the next header, and requests without an address share one rate-limit counter per route with a single warning ([test](../../conformance/goapi/client_address_test.go#L20))
  - [x] Background Tasks ([test](../../conformance/goapi/background_tasks_test.go#L55))
    - [x] A host runner receives deferred work; Go servers pass a WaitGroup's Go method instead of waitUntil ([test](../../conformance/goapi/background_tasks_test.go#L55))
  - Database Connections — *not applicable: Cloudflare Workers runtime*
  - Cloudflare Workers KV — *not applicable: Cloudflare Workers runtime*

## SAML SSO with Okta

- [ ] SAML SSO with Okta

## Astro Integration

- Astro Integration — *not applicable: JavaScript framework*
  - Mount the handler
  - Create a client
  - Auth Middleware
    - Astro Locals types
    - Middleware
    - Getting session on the server inside `.astro` file

## Convex Integration

- Convex Integration — *not applicable: JavaScript framework*
  - Set environment variables
  - Add Convex auth config
  - Create the authentication Convex Component
    - Create the component definition
    - Register the component
    - Create a authentication instance
    - Generate the schema
    - Export adapter functions
  - Create the authentication client instance
  - Configure Next.js server helpers
  - Mount handlers
  - Set up Convex client provider
  - Usage
    - Create your functions
    - Using the authentication client
    - Using the Convex React hooks
    - Using the server helpers
    - SSR with server components

## Effect Integration

- Effect Integration — *not applicable: JavaScript framework*
  - Mount the auth handler
  - Cross-origin requests
  - Protect application routes

## Electron Integration

- [x] Electron Integration ([test](../../plugins/electron/electron_test.go#L196))
  - [x] A server with the Electron plugin and the app's scheme trusted hands browser sign-ins to the desktop app with a single-use PKCE-bound code; the client halves are JavaScript only ([test](../../plugins/electron/electron_test.go#L196))
  - [x] Usage ([test](../../plugins/electron/electron_test.go#L196))
    - [x] A sign-in carrying the app's request answers with a code the app exchanges for its own session ([test](../../plugins/electron/electron_test.go#L196))
    - [x] Handling Authorization in the Browser ([test](../../plugins/electron/electron_test.go#L290))
      - [x] Sign-ins in the browser, social through the proxy route and later-finishing ones through the transfer cookie, hand a code to the app; a signed-in browser uses transfer-user ([test](../../plugins/electron/electron_test.go#L290))
      - [x] A signed-in browser hands its user to the app through transfer-user with a fresh code ([test](../../plugins/electron/electron_test.go#L355))
    - Handling Authentication in Electron — *not applicable: JavaScript only*
    - Sign Out — *not applicable: JavaScript only*
    - Subscribing to User Updates — *not applicable: JavaScript only*
    - Handling Errors — *not applicable: JavaScript only*
    - Manual Token Exchange — *not applicable: JavaScript only*
      - Front-end:
      - Electron:
    - User Image Proxy — *not applicable: JavaScript only*
    - Creating IPC bridges — *not applicable: JavaScript only*
  - [x] Options ([test](../../plugins/electron/electron_test.go#L453))
    - [x] The server plugin's options take effect; the client options are JavaScript only ([test](../../plugins/electron/electron_test.go#L453))
    - [x] Server plugin ([test](../../plugins/electron/electron_test.go#L453))
      - [x] The server plugin's ClientID, lifetimes and cookie prefix take effect ([test](../../plugins/electron/electron_test.go#L453))
      - [x] `codeExpiresIn?` ([test](../../plugins/electron/electron_test.go#L453))
        - [x] codeExpiresIn sets the code's and the transfer cookie's lifetime ([test](../../plugins/electron/electron_test.go#L453))
      - [x] `redirectCookieExpiresIn?` ([test](../../plugins/electron/electron_test.go#L453))
        - [x] redirectCookieExpiresIn sets the redirect cookie's lifetime ([test](../../plugins/electron/electron_test.go#L453))
      - [x] `cookiePrefix?` ([test](../../plugins/electron/electron_test.go#L453))
        - [x] cookiePrefix starts the redirect cookie's name ([test](../../plugins/electron/electron_test.go#L453))
      - [x] `clientID?` ([test](../../plugins/electron/electron_test.go#L453))
        - [x] clientID is required in the app's requests and names the redirect cookie ([test](../../plugins/electron/electron_test.go#L453))
    - Proxy client — *not applicable: JavaScript only*
      - `protocol`
      - `callbackPath?`
      - `clientID?`
      - `cookiePrefix?`
    - Client plugin — *not applicable: JavaScript only*
      - `signInURL`
      - `protocol`
      - `callbackPath?`
      - `storage`
      - `storagePrefix?`
      - `cookiePrefix?`
      - `channelPrefix?`
      - `clientID?`
      - `sanitizeUser?`
      - `userImageProxy?`
      - `disableCache?`

## Elysia Integration

- Elysia Integration — *not applicable: JavaScript framework*
  - Mount the handler
  - CORS
  - Macro

## Encore Integration

- Encore Integration — *not applicable: JavaScript framework*
  - Mount the handler
  - CORS
  - Trusted Origins
  - Local Development
  - Protecting Endpoints
  - Learn More

## Expo Integration

- [x] Expo Integration ([test](../../plugins/expo/expo_test.go#L415))
  - [x] A server with the Expo plugin and the app's scheme trusted serves a native app's email sign-up and sign-in without browser headers; social and ID token sign-in have their own cases, and the client halves are JavaScript only ([test](../../plugins/expo/expo_test.go#L415))
  - Configure A authentication Backend — *not applicable: JavaScript only*
  - [x] Add the Expo Plugin on Your Server ([test](../../plugins/expo/expo_test.go#L415))
    - [x] A server with the Expo plugin and email and password sign-in lets a native app sign up, sign in and read its session without browser headers ([test](../../plugins/expo/expo_test.go#L415))
  - Initialize authentication Client — *not applicable: JavaScript only*
  - [x] Scheme and Trusted Origins ([test](../../conformance/goapi/trusted_origins_test.go#L82))
    - [x] An app scheme listed in TrustedOrigins admits its deep-link callbacks ([test](../../conformance/goapi/trusted_origins_test.go#L82))
    - [x] Development Mode ([test](../../conformance/goapi/trusted_origins_test.go#L82))
      - [x] Expo development wildcards admit exp:// URLs on local IPv4 addresses ([test](../../conformance/goapi/trusted_origins_test.go#L82))
  - Configure Metro Bundler — *not applicable: JavaScript only*
  - [x] Usage ([test](../../plugins/expo/expo_test.go#L415))
    - [x] A native app signs up, signs in and reads its session with only the Expo-Origin header; its social sign-in is covered under Social Sign-In ([test](../../plugins/expo/expo_test.go#L415))
    - [x] Authenticating Users ([test](../../conformance/goapi/provider_redirects_test.go#L143))
      - [x] A native app's request without Origin, Referer or fetch metadata and without cookies signs up, signs in and reads its session ([test](../../conformance/goapi/provider_redirects_test.go#L143))
      - [x] Social Sign-In ([test](../../plugins/expo/expo_test.go#L233))
        - [x] A social sign-in the app starts with an app-scheme callbackURL returns to that deep link with the session's cookies, under both state strategies ([test](../../plugins/expo/expo_test.go#L233))
      - [x] IdToken Sign-In ([test](../../providers/google_flow_test.go#L216))
        - [x] With an Apple ID token and nonce, the released client's signIn.social signs in on both runtimes when the token's audience is the app bundle ID or an explicitly listed audience, and answers 401 with no session otherwise ([test](../../conformance/apple-native.mjs#L37))
        - [x] A Google ID token submitted to sign-in/social is checked against Google's keys, audience and nonce and signs in without a redirect; Apple and Facebook ID tokens are covered by their sibling cases ([test](../../providers/google_flow_test.go#L216))
        - [x] A Facebook Limited Login ID token with its nonce, or an access token bound to the app, signs in through sign-in/social (deviation: the Limited Login nonce is required) ([test](../../providers/facebook_test.go#L113))
    - Session — *not applicable: JavaScript only*
    - Making Authenticated Requests to Your Server — *not applicable: JavaScript only*
      - Example: Usage With TRPC
  - [x] Options ([test](../../plugins/expo/expo_test.go#L203))
    - [x] The server plugin's option, DisableOriginOverride, is tested; the client options belong to the JavaScript client ([test](../../plugins/expo/expo_test.go#L203))
    - Expo Client — *not applicable: JavaScript only*
      - storage
      - scheme
      - disableCache
      - cookiePrefix
    - [x] Expo Servers ([test](../../plugins/expo/expo_test.go#L203))
      - [x] The server plugin's only option is DisableOriginOverride ([test](../../plugins/expo/expo_test.go#L203))
      - [x] disableOriginOverride ([test](../../plugins/expo/expo_test.go#L203))
        - [x] DisableOriginOverride stops copying Expo-Origin into a request without Origin, which is then refused ([test](../../plugins/expo/expo_test.go#L203))

## Express Integration

- Express Integration — *not applicable: JavaScript framework*
  - Mount the handler
  - Cors Configuration
  - Getting the User Session

## authentication Fastify Integration Guide

- authentication Fastify Integration Guide — *not applicable: JavaScript framework*
  - Authentication Handler Setup
  - Trusted origins
  - Configuring CORS
  - Getting the User Session

## Hono Integration

- Hono Integration — *not applicable: JavaScript framework*
  - Setup
    - Create a Hono App
    - Mount the Auth Handler
    - Additional Configuration
      - Cloudflare Workers
  - CORS
  - Middleware
  - Hono RPC

## Lynx Integration

- Lynx Integration — *not applicable: JavaScript framework*
  - Create Client Instance
  - Usage
    - Authentication Methods
    - Hooks
      - useSession
    - Store Integration
    - Advanced Store Usage
  - Plugin Support
  - Error Handling
  - Features
    - Cross-Platform Support
    - Optimized Performance
    - Nanostores Integration
    - Selective Re-rendering
    - Full API Compatibility
    - TypeScript Support

## NestJS Integration

- NestJS Integration — *not applicable: JavaScript framework*
  - Basic Setup
    - 1. Disable Body Parser
    - 2. Import AuthModule
    - 3. Route Protection
      - Global by default
  - Full Documentation

## Next.js integration

- Next.js integration — *not applicable: JavaScript framework*
  - Create API Route
  - Create a client
  - RSC and Server actions
    - Example: Getting Session on a server action
    - Example: Getting Session on a RSC
    - Server Action Cookies
  - Auth Protection
    - Next.js 16+ (Proxy)
    - Next.js 15.2.0+ (Node.js Runtime Middleware)
    - Next.js 13-15.1.x (Edge Runtime Middleware)
      - For Next.js release `15.1.7` and below
      - For Next.js release `15.2.0` and above
      - Cookie-based checks (recommended for all versions)
    - How to handle auth checks in each page/route
  - Next.js 16 Compatibility
    - Migration Guide

## Nitro Integration

- Nitro Integration — *not applicable: JavaScript framework*
  - Create a new Nitro Application
    - Prisma Adapter Setup
    - Update Prisma Schema
  - Mount The Handler
    - CORS
    - Auth Guard/Middleware
    - Example

## Nuxt Integration

- Nuxt Integration — *not applicable: JavaScript framework*
  - Mount the handler
  - Create a client
  - Use the session
  - Protect pages
  - Protect server routes
  - Use the client during SSR
  - Reuse with a Nuxt layer
  - Resources & examples

## React Router v7 Integration

- React Router v7 Integration — *not applicable: JavaScript framework*
  - Create auth instance
  - Create API Route
    - React Router v7
    - Remix v2 (Legacy)
  - Create a client
    - Sign Up
      - React Router v7
      - Remix v2 (Legacy)
    - Sign In
      - React Router v7
    - Remix v2 (Legacy)

## SolidStart Integration

- SolidStart Integration — *not applicable: JavaScript framework*
  - Mount the handler

## SvelteKit Integration

- SvelteKit Integration — *not applicable: JavaScript framework*
  - Mount the handler
  - Populate session data in the event (`event.locals`)
  - Server Action Cookies
  - Create a client

## TanStack Start Integration

- TanStack Start Integration — *not applicable: JavaScript framework*
  - Usage
    - Mount the handler
    - Usage tips
    - Protecting Resources
      - Protecting Routes
      - Protecting Multiple Routes (Layout)
      - Protecting Server Functions

## Waku Integration

- Waku Integration — *not applicable: JavaScript framework*
  - Mount the handler
  - Create a client
  - Collect cookies from server code
  - Write cookies to the response
  - Resolve the session before rendering
  - Read the session
  - Usage
    - Sign in from the client
    - Sign out from a server action
    - Redirect optimistically in middleware
    - Show the session on static pages
