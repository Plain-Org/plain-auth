# Issue a machine access token

An application exchanges its own credentials for an access token at `POST /api/auth/oauth2/token` on any supported router. Each token represents the registered client and carries its granted scopes and expiry. A client can request one or more resource audiences and bind the token to its own key.

## Configure the issuer

A client can find the token endpoint and public verification keys from the issuer URL using [authorization-server discovery](oauth-issuer-discovery.md).

Enable the `oauth-provider` schema profile on SQLite, PostgreSQL or MySQL. Mount the plugin returned by `oauthprovider.New`. Register a confidential application with the `client_credentials` grant and the authentication method it will use, then have an authorized operator grant it machine scopes. A new client starts with an empty grant. [Registration and scope management](oauth-client-registration.md#grant-machine-to-machine-scopes) · [Mount the handler](routers.md) · [Database setup](schema.md#oauth-authorization-server-tables)

```go
opts := oauthprovider.Options{
    Scopes: []string{"reports:read", "reports:export"},
    Tokens: oauthprovider.TokenOptions{
        MachineLifetime: 10 * time.Minute,
        ScopeLifetimes:  map[string]time.Duration{"reports:export": 2 * time.Minute},
        OpaquePrefix:    "at_",
    },
}
```

Add the host's `ClientPrivileges` callback before passing these options to both the auth plugin and the client manager. The default machine lifetime is one hour. A token requesting multiple scopes gets the shortest applicable lifetime. `Tokens.CustomTokenResponseFields` adds fields to the response; see [token response fields](oauth-authorization-code.md#add-fields-to-token-responses). `Tokens.CustomAccessTokenClaims` adds claims to signed resource tokens and to the introspection of opaque ones, which asks it again; see [access token claims](oauth-extensions.md#add-access-token-claims). `Tokens.ScopeExpiresAt` caps a scope at an instant instead, and a request for a scope whose instant has passed answers 400 `invalid_scope`, where another runtime issues a token that has already expired. Configure positive durations in whole seconds. With rate limiting enabled, the default endpoint limit is 20 requests per minute per client IP. `Tokens.RateLimit` overrides it, and an empty rule uses the host's global limit.

## Request a token in Go

Use `golang.org/x/oauth2/clientcredentials`. Choose `AuthStyleInHeader` for a client registered with `client_secret_basic` or `AuthStyleInParams` for `client_secret_post`. The Go OAuth client handles form encoding, including special characters in IDs and secrets.

```go
package example

import (
    "context"

    "golang.org/x/oauth2"
    "golang.org/x/oauth2/clientcredentials"
)

func reportsTokens(ctx context.Context, tokenURL, id, secret string) oauth2.TokenSource {
    config := clientcredentials.Config{
        TokenURL:     tokenURL,
        ClientID:     id,
        ClientSecret: secret,
        AuthStyle:    oauth2.AuthStyleInHeader,
        Scopes:       []string{"reports:read"},
    }
    return config.TokenSource(ctx)
}
```

Reuse the returned token source for the application's lifetime. Its `Token()` method reuses a valid token and obtains another when needed. Set `tokenURL` to your public auth mount followed by `/oauth2/token`.

For a `client_secret_post` registration, the equivalent form request is:

```sh
curl --request POST "$AUTH_URL/api/auth/oauth2/token" \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "client_secret=$CLIENT_SECRET" \
  --data-urlencode 'scope=reports:read'
```

Here `AUTH_URL` is the public origin and `/api/auth` is the default mount. Supply the scope as a space-separated string or omit it to request the full machine grant. Sending an empty `scope` is invalid. A successful JSON response contains `access_token`, `token_type` (`Bearer` or `DPoP`), `scope`, `expires_in` in seconds and `expires_at` as a Unix timestamp.

## Token storage and errors

Plain Auth generates a fresh credential for each successful exchange. For an opaque token, it stores a SHA-256 digest encoded in unpadded base64url. `Tokens.OpaquePrefix` applies to the returned opaque value. `Tokens.GenerateOpaqueToken` and `Tokens.HashOpaqueToken` customize the unprefixed value and its stored digest. If registration uses a randomized secret-storage function, configure `Registration.VerifySecret` to check an unprefixed secret against its stored representation. A deterministic `StoreSecret` can also be used for comparison.

The SQL adapters recheck the registration, credential, grant, and scopes when inserting the token. A rotation, deletion or withdrawal of permissions during issuance can reject the exchange. Deleting the application also deletes its stored tokens. [SQL and Go client tests](../adapters/sqlstore/oauth_machine_token_test.go) · [Issuance, independent introspection and revocation tests](../conformance/oauth-machine-tokens.mjs)

| Response | Meaning |
| --- | --- |
| 400 `invalid_request` | A required parameter is missing, a client authentication parameter is repeated, or multiple authentication methods were used. |
| 400 or 401 `invalid_client` | Client identification or authentication failed. Failed Basic authentication returns 401 with `WWW-Authenticate: Basic`. |
| 400 `unauthorized_client` | The client cannot use the grant or has no machine scopes. |
| 400 `invalid_scope` | A requested permission falls outside the current machine grant. |
| 400 `invalid_target` | A resource is unavailable or the issuing application lacks a required link. |
| 400 `invalid_dpop_proof` | The client requires a sender proof, or the proof is invalid or already used. Generate a fresh proof for this request. |
| 415 `UNSUPPORTED_MEDIA_TYPE` | Send the token request as `application/x-www-form-urlencoded`. |

Confidential registrations can authenticate with a shared secret or a signed client assertion. For a key-based registration, generate a fresh assertion for each exchange. [Signed client assertions](oauth-client-assertions.md) · [OAuth feature checklist](parity/plugins/oauth-provider.md)

## Request access to a resource

Register each API's absolute URI or URN with the resource manager and link the application to every API it may call. Send one `resource` form field per intended audience. In Go, set the OAuth client's `EndpointParams` before constructing the token source. [Register and link audiences](oauth-resource-management.md)

```go
config.EndpointParams = url.Values{
    "resource": {"https://reports.example.com", "urn:example:files"},
}
token, err := config.Token(ctx)
```

Import `net/url` for this example. Omitting `resource` issues an opaque token without an audience. For targeted tokens, enable `auth.NewJWT` and install the `jwt` schema profile to sign JWT access tokens. Without that plugin the issuer uses opaque tokens. Set `Tokens.OpaqueResourceTokens` to use opaque tokens for these exchanges even when the host uses the JWT plugin elsewhere. The handler accepts up to 64 resource parameters, matching the introspection audience limit. [Signing keys and migration](jwt.md)

The default requires a current link from the issuing client to each named resource. `Tokens.AllowUnlinkedResources` lets confidential clients request enabled, registered resources without a link. Resource allowlists still narrow the requested scopes. The issuer rejects a request if the intersection becomes empty. Expiry uses the shortest of the machine lifetime, each originally requested scope lifetime and each resource lifetime. If any target requires a sender binding, supply a DPoP proof. A client can explicitly name the public mount's UserInfo URL as an implicit audience. Reading a user's profile separately requires a user grant.

A signed token uses `typ=at+jwt` and carries a distinct `jti`. Its `sub`, `azp` and `client_id` identify the application. A single audience is a string and multiple audiences appear in first-requested order with duplicates removed. Each resource may pin a signing algorithm or key. Conflicting pins reject the request. A signing failure returns an error. Resource claims merge in request order with the last distinct resource taking precedence. The issuer controls the subject, scopes, expiry and sender binding.

An opaque grant stores the original resource list, the narrowed scopes and any sender thumbprint together. Introspection reads the current resource claims in the stored order, including repeated resources. A custom adapter implements `oauthprovider.ResourceMachineTokenStore` to lock the registration, policies and links together before issuing a targeted token. [Cross-runtime issuance and verification](../conformance/oauth-resource-machine-tokens.mjs) · [Concurrent policy changes on three databases](../adapters/sqlstore/oauth_machine_resources_test.go)

## Bind a machine token to the client's key

A confidential client can request an opaque sender-bound token by sending a `DPoP` header with its client-credentials exchange. To require proofs for every exchange by an application, register it with `dpop_bound_access_tokens: true`. Client authentication still uses its registered secret or signed assertion. Each proof is single use, including retries. [DPoP token requests, RFC 9449 §5](https://www.rfc-editor.org/rfc/rfc9449.html#section-5)

Sign a proof with the client's private key and put its **public** JWK in the protected header. This Go example uses an Ed25519 client key and `github.com/go-jose/go-jose/v4`. Pass the issuer's public token endpoint URL to `tokenProof`, including its configured mount path.

```go
func tokenProof(key ed25519.PrivateKey, tokenURL string) (string, error) {
    pub := (&jose.JSONWebKey{Key: key}).Public()
    opts := new(jose.SignerOptions).WithType("dpop+jwt").WithHeader("jwk", pub)
    signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
    if err != nil {
        return "", err
    }
    payload, err := json.Marshal(map[string]any{
        "htm": "POST", "htu": tokenURL, "iat": time.Now().Unix(), "jti": rand.Text(),
    })
    if err != nil {
        return "", err
    }
    signed, err := signer.Sign(payload)
    if err != nil {
        return "", err
    }
    return signed.CompactSerialize()
}
```

Use `crypto/ed25519`, `crypto/rand`, `encoding/json` and `time` alongside the JOSE package. Set `req.Header.Set("DPoP", proof)` on the form request shown above. A successful exchange returns `token_type: "DPoP"`. Keep the key for the lifetime of the issued token. For each protected request, sign a fresh proof with that key and include `ath`, the unpadded base64url SHA-256 digest of the literal access token, including any configured prefix. Send both `Authorization: DPoP <access_token>` and the `DPoP` proof. [Verify the proof in your API](oauth-resource-discovery.md#verify-a-sender-bound-access-token-on-a-protected-route)

Configure the issuer with `oauthprovider.Options{DPoP: oauthprovider.DPoPOptions{...}}`. `SigningAlgorithms` and `ProofMaxAge` control the accepted proofs. The included SQL adapters share replay records across issuer instances automatically. They keep them with the other verification records in the database, also when `Options.SecondaryStorage` holds sessions. [Secondary storage test](../adapters/sqlstore/dpop_secondary_storage_test.go) To use a separate Redis or Valkey namespace, supply its store in `DPoP.ReplayStore`. A custom token adapter must implement `DPoPMachineTokenStore` to atomically persist the sender thumbprint with the token. Configure shared replay storage when that adapter serves multiple instances. [Cross-runtime issuance and revocation test](../conformance/dpop-machine-tokens.mjs)

## Check whether a token is active

A confidential application can inspect its own signed or opaque access tokens and refresh tokens at `POST /api/auth/oauth2/introspect`. Authenticate using the registered method. A signed client assertion can address the introspection endpoint or the issuer. For a `client_secret_post` registration, send the following request from your server.

```sh
curl --request POST "$AUTH_URL/api/auth/oauth2/introspect" \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "client_secret=$CLIENT_SECRET" \
  --data-urlencode "token=$ACCESS_TOKEN" \
  --data-urlencode 'token_type_hint=access_token'
```

An active access token returns the published issuer in `iss`, the same value discovery and signed tokens carry, where another runtime reports an opaque or refresh token's configured spelling, such as one with a trailing slash. It also returns the issuing application in `client_id` and `azp`, its space-separated `scope`, and Unix timestamps in `iat` and `exp`. Before authorizing an operation, check `active`, the intended audience, the required scopes, and any sender binding in `cnf`.

An unknown, expired, revoked or unauthorized token returns HTTP 200 with only `{"active":false}`. Invalid client credentials produce an OAuth error. The optional `token_type_hint` can be omitted. The response uses `Cache-Control: no-store`.

With rate limiting enabled, the default is 100 introspection requests per minute per client IP. Set `Tokens.IntrospectionRateLimit` to override the limit, or supply an empty `auth.RateLimitRule` to use your host's global rule. If you customize `Tokens.HashOpaqueToken`, return the same digest each time for the same unprefixed token. Custom stores supporting delegated grants implement `oauthprovider.OpaqueAccessIntrospectionStore`. Return the caller registration, token, issuing registration, session, audiences, and resource links from a consistent database snapshot. Custom stores serving only machine tokens can implement `oauthprovider.MachineIntrospectionStore`. [Cross-runtime tests](../conformance/oauth-introspection.mjs) · [SQL adapter tests](../adapters/sqlstore/oauth_introspection_test.go)

To end access early, submit the token to `POST /api/auth/oauth2/revoke` using the issuing application's credentials. Its next introspection returns `{"active":false}`. [Revoke a token](oauth-token-revocation.md)

## Inspect a delegated token as a resource server

Register your API as a confidential OAuth client, then link that client to its registered resource identifier. Submit the access token to the introspection endpoint using the API’s own client credentials. A link to any one of the token’s explicit resource audiences authorizes inspection. Every audience must still exist. The implicit UserInfo endpoint can appear in the audience but grants no other client access. A token without a resource audience is visible only to its issuing application. [Manage resources and link a client](oauth-resource-management.md)

For a delegated opaque access token, `sub` identifies the user. A pairwise registration uses the issuing application’s sector even when another client inspects the token. A session-bound grant includes `sid` and becomes inactive when the session expires or ends. An unbound grant can remain active without a session. Key-bound tokens report `token_type: "DPoP"` and their confirmation key. Other tokens report `"Bearer"`. The introspection response describes the binding. Your resource server still verifies the proof accompanying each protected request.

The `aud` claim is a string for one audience and an array for several. For a resource-targeted grant with the `openid` scope, the issuer also includes its UserInfo endpoint. Resource policy claims are merged in audience order, with later resources taking precedence. The issuer controls identity, audience, binding, expiry and other protocol fields. Disabling a resource preserves outstanding grants. Deleting any named resource makes the token inactive. [Delegated access tests](../conformance/oauth-opaque-introspection.mjs) · [SQL consistency tests](../adapters/sqlstore/oauth_opaque_introspection_test.go)

## Inspect a signed access token

Enable `auth.NewJWT` alongside the OAuth provider and install the `jwt` and `oauth-provider` SQL profiles. Send the compact signed token to the same form-encoded introspection endpoint using the issuing application's credentials or a linked resource server's credentials. Set `token_type_hint=access_token` to limit the request to access tokens. [Signing keys and algorithms](jwt.md) · [Database profiles](databases.md)

Plain Auth verifies the signature using its published keys and configured algorithms. The expected `iss` is the published issuer, from `auth.JWTOptions.Issuer` when set and otherwise from the auth mount's public URL, and a token naming the configured spelling, such as one with a trailing slash, is accepted too; another runtime checks only the configured spelling here. The implicit UserInfo audience always uses the public mount, including a custom base path. A token can omit `kid` when exactly one eligible key matches the algorithm. A key-store outage or an ambiguous signing key returns a server error so the caller can retry.

The signed `azp` identifies the issuing client. It must still be enabled, every explicit resource audience must still exist, and any session named by `sid` must still be active. A resource server needs a current link to at least one explicit resource audience. The response retains claims from issuance, including custom claims. Introspection adds the current activity result, the issuing client ID, the binding type, and any applicable pairwise subject. Editing a resource's custom claims affects previously issued opaque tokens and newly minted JWTs. Existing JWTs retain their signed values.

An expired signed token or an inactive grant returns only `{"active":false}`. An unrecognized signature or issuer can still match a stored opaque token. This also supports hosts that generate opaque tokens containing periods. A custom store implements `oauthprovider.SignedAccessIntrospectionStore` to check the caller, issuing registration, session and resource links in a single snapshot. [Cross-runtime tests](../conformance/oauth-signed-introspection.mjs) · [Three-engine tests](../adapters/sqlstore/oauth_signed_introspection_test.go) · [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2)

## Inspect a refresh token

Send a form-encoded request to the introspection endpoint with the refresh token and the issuing application's registered client credentials. Set `token_type_hint=refresh_token` to look up a refresh token directly. An omitted or unknown hint checks for a matching access token first. A recognized inactive access token yields `{"active":false}`.

```sh
curl --request POST "$AUTH_URL/api/auth/oauth2/introspect" \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "client_secret=$CLIENT_SECRET" \
  --data-urlencode "token=$REFRESH_TOKEN" \
  --data-urlencode 'token_type_hint=refresh_token'
```

An active refresh grant returns its `client_id`, issuer, issue time, expiry, granted scopes and token type. A stored confirmation binding is returned in `cnf`. A DPoP thumbprint sets `token_type` to `DPoP`. The issuing application authenticates to introspect any of its grants, including those with a binding. The resulting claims describe the grant.

| Grant state | Introspection result |
| --- | --- |
| Live browser session | Includes the user's `sub` and the live session's `sid`. |
| Expired or deleted session, grant has `offline_access` | Stays active until token expiry or revocation. The response omits `sid`. |
| Expired or deleted session, session-bound grant without `offline_access` | Returns only `{"active":false}`. |
| Grant issued without a browser session or authorization code | Can stay active without `sid`. |
| Unknown, expired, revoked or owned by another application | Returns only `{"active":false}`. |

For a registration with `subject_type=pairwise`, configure the same `Options.PairwiseSecret` on every issuer instance. The subject derives from the user ID and the normalized host of the first registered redirect URI, including a non-default port. If the configured secret is missing for a stored pairwise client, the request fails and the user's account ID stays private.

`Tokens.RefreshPrefix`, `Tokens.DecodeRefreshToken` and `Tokens.HashRefreshToken` apply to both introspection and revocation. A decoder can return `oauthprovider.ErrInvalidRefreshToken` for an unrecognized envelope. Storage and operational decoder failures return an HTTP error, allowing callers to distinguish a service failure from an inactive token. For a custom adapter, implement `oauthprovider.RefreshIntrospectionStore` alongside `MachineIntrospectionStore`. [Cross-runtime authorization-code exchange](../conformance/oauth-refresh-introspection.mjs) · [Database integration tests](../adapters/sqlstore/oauth_refresh_introspection_test.go)
