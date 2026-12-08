# OAuth proxy

[Feature index](../README.md)

## Interfaces

- [ ] OAuth proxy endpoints, types and options
  - [x] Use one registered callback with independent deployments and session stores ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L46))
  - [x] `GET /callback/:id/oauth-proxy` ([test](../../../oauth_proxy_test.go#L109))
    - [x] Consume the originating browser state once and verify the provider before creating the preview session ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L242))
    - [x] Complete a popup across sites and return its session to the trusted opener ([test](../../../conformance/core.test.mjs#L1876))
    - [x] Enforce verification required by the production provider when completing sign-in on a separately configured preview ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L390))
    - [x] A proxied preview's state cookie lasts the flow's ten minutes, since its completion needs the cookie, on three engines ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L189))
    - [x] Refuse a completion with an untrusted or different callback, two profiles, or a record sealed for another mount, production origin or preview, setting no cookie, and let the bound record proceed ([test](../../../oauth_proxy_test.go#L109))
  - [ ] `GET /oauth-proxy-callback`
    - [x] Accept the unqualified return path for a returning account through the released browser client ([test](../../../conformance/core.test.mjs#L1866))
  - [x] `OAuthProxyOptions` ([test](../../../oauth_proxy_test.go#L16))
    - [x] Configure the registered origin, current origin, lifetime and shared key ([test](../../../oauth_proxy_test.go#L16))
    - [x] `currentURL` ([test](../../../oauth_proxy_test.go#L159))
      - [x] Discover a hosting origin or fall back to the configured public URL ([test](../../../oauth_proxy_test.go#L159))
    - [x] `productionURL` ([test](../../../oauth_proxy_test.go#L16))
      - [x] Override the registered origin or load it from the process environment ([test](../../../oauth_proxy_test.go#L16))
    - [x] `maxAge` ([test](../../../oauth_proxy_test.go#L57))
      - [x] Check the profile lifetime and tolerate bounded clock skew ([test](../../../oauth_proxy_test.go#L57))
    - [x] `secret` ([test](../../../oauth_proxy_test.go#L57))
      - [x] Reject wrong-purpose records and honor only keys in the configured ring ([test](../../../oauth_proxy_test.go#L57))
  - [x] `oAuthProxy` ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L46))
    - [x] Install the plugin with separate provider credentials, databases and signing keys ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L46))

## OAuth Proxy

- [ ] OAuth Proxy
  - [x] Exchange the code on production without storing the user, create the user and session only on the preview, and leave production's own sign-in unproxied ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L282))
  - Upgrading existing deployments — *not applicable: cutover notes for the other runtime's earlier releases and their proxy state format; this library has no earlier proxy format to upgrade from*
  - [x] How it works ([test](../../../conformance/core.test.mjs#L1871))
    - [x] Follow the complete production-to-preview return with host-scoped cookies in Chrome ([test](../../../conformance/core.test.mjs#L1871))
  - [ ] Options
    - [x] productionURL ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L228))
      - [x] Send the production redirect URI and bypass the proxy on production itself ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L228))
    - [x] currentURL ([test](../../../oauth_proxy_test.go#L159))
      - [x] Check all supported host environment fallbacks ([test](../../../oauth_proxy_test.go#L159))
    - [x] maxAge ([test](../../../oauth_proxy_test.go#L57))
      - [x] Accept the configured boundary and reject expired or future-dated profiles ([test](../../../oauth_proxy_test.go#L57))
    - [x] secret ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L46))
      - [x] Complete a flow with shared proxy credentials and per-environment session secrets ([test](../../../adapters/sqlstore/oauth_proxy_test.go#L46))
