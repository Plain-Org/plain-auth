package sqlstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	pk "github.com/Plain-Org/plain-auth/plugins/passkey"
	"github.com/Plain-Org/plain-auth/schema"
	"github.com/go-webauthn/webauthn/protocol"
)

const passkeyPeerOrigin = "https://login.example.test"

// passkeyPeers are two auth instances on separate stores of one database, so
// a ceremony begun on first finishes on second.
type passkeyPeers struct {
	stores        [2]*Store
	first, second *auth.Auth
	owner         auth.AuthResult
	session       *http.Cookie
}

func newPasskeyPeers(t *testing.T, dialect string, plugin pk.Options, opts auth.Options) *passkeyPeers {
	t.Helper()
	ctx := t.Context()
	plugin.RPID, plugin.RPName, plugin.Origins = "example.test", "Test", []string{passkeyPeerOrigin}
	p, err := pk.New(plugin)
	if err != nil {
		t.Fatal(err)
	}
	ddl, err := schema.Generate(dialect, []string{"passkey"})
	if err != nil {
		t.Fatal(err)
	}
	dsn := organizationTestDSN(t, dialect)
	peers := &passkeyPeers{}
	for i := range peers.stores {
		s, err := OpenWithSchema(ctx, dialect, dsn, ddl)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		peers.stores[i] = s
	}
	off := false
	opts.Secret, opts.BaseURL, opts.EmailAndPassword, opts.RateLimit, opts.Plugins = "test-only-passkey-0123456789-abcdefgh", passkeyPeerOrigin, true, &off, []auth.Plugin{p}
	opts.Store = peers.stores[0]
	if peers.first, err = auth.New(opts); err != nil {
		t.Fatal(err)
	}
	opts.Store = peers.stores[1]
	if peers.second, err = auth.New(opts); err != nil {
		t.Fatal(err)
	}
	peers.owner, err = peers.first.SignUpEmail(ctx, auth.SignUpInput{Email: "owner@example.test", Name: "Owner", Password: "local sample passphrase"}, auth.RequestMeta{})
	if err != nil {
		t.Fatal(err)
	}
	peers.session = peers.first.SessionCookie(peers.owner.Token, true)
	return peers
}

// call sends one passkey request to server and fails unless it answers
// status. path is relative to /api/auth/passkey/ and may carry a query. A
// JSON array answer comes back under "items".
func (p *passkeyPeers) call(t *testing.T, server *auth.Auth, path string, payload any, status int, cookies ...*http.Cookie) (map[string]any, []*http.Cookie) {
	t.Helper()
	var body bytes.Buffer
	method := "GET"
	if payload != nil {
		method = "POST"
		if err := json.NewEncoder(&body).Encode(payload); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, passkeyPeerOrigin+"/api/auth/passkey/"+path, &body)
	r.Header.Set("Origin", passkeyPeerOrigin)
	if payload != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	server.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s: got %d want %d: %s", path, w.Code, status, w.Body.String())
	}
	var out any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if items, ok := out.([]any); ok {
		return map[string]any{"items": items}, w.Result().Cookies()
	}
	return out.(map[string]any), w.Result().Cookies()
}

// Registration options advertise the configured attachment and resident-key
// requirement, the defaults when they are unset, and the attachment a
// request asks for; any other attachment is refused before the session is
// read.
func TestPasskeyAuthenticatorSelection(t *testing.T) {
	defaults := map[string]any{"residentKey": "preferred", "requireResidentKey": false, "userVerification": "preferred"}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range defaults {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	required := pk.AuthenticatorSelection{Attachment: protocol.CrossPlatform, ResidentKey: protocol.ResidentKeyRequirementRequired}
	for _, tc := range []struct {
		name   string
		config pk.AuthenticatorSelection
		query  string
		want   map[string]any
	}{
		{"defaults", pk.AuthenticatorSelection{}, "", defaults},
		{"platform request", pk.AuthenticatorSelection{}, "platform", with(map[string]any{"authenticatorAttachment": "platform"})},
		{"cross-platform request", pk.AuthenticatorSelection{}, "cross-platform", with(map[string]any{"authenticatorAttachment": "cross-platform"})},
		{"configured cross-platform", required, "", with(map[string]any{"authenticatorAttachment": "cross-platform", "residentKey": "required", "requireResidentKey": true})},
		{"request replaces configured", required, "platform", with(map[string]any{"authenticatorAttachment": "platform", "residentKey": "required", "requireResidentKey": true})},
		{"configured platform", pk.AuthenticatorSelection{Attachment: protocol.Platform, ResidentKey: protocol.ResidentKeyRequirementDiscouraged}, "", with(map[string]any{"authenticatorAttachment": "platform", "residentKey": "discouraged"})},
		{"discouraged verification", pk.AuthenticatorSelection{UserVerification: protocol.VerificationDiscouraged}, "", with(map[string]any{"userVerification": "discouraged"})},
		{"required verification", pk.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}, "", with(map[string]any{"userVerification": "required"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPasskeyPeers(t, "sqlite", pk.Options{AuthenticatorSelection: tc.config}, auth.Options{})
			path := "generate-register-options"
			if tc.query != "" {
				path += "?authenticatorAttachment=" + tc.query
			}
			options, _ := p.call(t, p.first, path, nil, 200, p.session)
			if got := options["authenticatorSelection"]; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("registration options advertised %v, want %v", got, tc.want)
			}
			if got := options["extensions"]; !reflect.DeepEqual(got, map[string]any{"credProps": true}) {
				t.Fatalf("registration options without a resolver asked for %v, want credProps", got)
			}
		})
	}
	// Sign-in options ask for the same user verification.
	for _, uv := range []protocol.UserVerificationRequirement{protocol.VerificationDiscouraged, protocol.VerificationPreferred, protocol.VerificationRequired} {
		p := newPasskeyPeers(t, "sqlite", pk.Options{AuthenticatorSelection: pk.AuthenticatorSelection{UserVerification: uv}}, auth.Options{})
		if options, _ := p.call(t, p.first, "generate-authenticate-options", nil, 200); options["userVerification"] != string(uv) {
			t.Fatalf("sign-in options for %s asked for %v", uv, options["userVerification"])
		}
	}
	for _, bad := range []pk.Options{
		{AuthenticatorSelection: pk.AuthenticatorSelection{UserVerification: "sometimes"}},
		{RequireUserVerification: true, AuthenticatorSelection: pk.AuthenticatorSelection{UserVerification: protocol.VerificationDiscouraged}},
	} {
		bad.RPID, bad.RPName, bad.Origins = "localhost", "Local", []string{"http://localhost"}
		if _, err := pk.New(bad); err == nil {
			t.Errorf("passkey.New accepted user verification %+v", bad)
		}
	}
	p := newPasskeyPeers(t, "sqlite", pk.Options{}, auth.Options{})
	for _, refused := range []struct {
		query   string
		cookies []*http.Cookie
	}{{"roaming", nil}, {"roaming", []*http.Cookie{p.session}}, {"", []*http.Cookie{p.session}}, {"platform&authenticatorAttachment=platform", []*http.Cookie{p.session}}} {
		body, set := p.call(t, p.first, "generate-register-options?authenticatorAttachment="+refused.query, nil, 400, refused.cookies...)
		if body["code"] != "VALIDATION_ERROR" || body["message"] != `[query.authenticatorAttachment] Invalid option: expected one of "platform"|"cross-platform"` || len(set) != 0 {
			t.Fatalf("an unknown authenticator attachment was not refused: %v", body)
		}
	}
}

// Extension resolvers run for each options request, their inputs travel
// with the challenge to another instance, registration always asks for
// credProps, and unrequested client outputs are accepted. The sign-in
// callback sees each verified assertion outside any store transaction,
// before the counter is saved and the session issued, and can refuse it.
func TestPasskeyCeremonyOptionsAcrossEngines(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			var p *passkeyPeers
			calls := map[string]int{}
			misconfigured := false
			var refusal error
			var seen []pk.VerifiedAuthentication
			var during [][2]int
			// stored reads the passkey's counter and the owner's session count
			// on the instance that finishes the ceremony. SQLite has one
			// connection, so the read blocks if a transaction holds it.
			stored := func(ctx context.Context, id string) [2]int {
				var counter, sessions int
				st := p.stores[1]
				if err := st.db.QueryRowContext(ctx, st.bind(`SELECT "counter" FROM "passkey" WHERE "id"=?`), id).Scan(&counter); err != nil {
					t.Error(err)
				}
				if err := st.db.QueryRowContext(ctx, st.bind(`SELECT COUNT(*) FROM "session" WHERE "userId"=?`), p.owner.User.ID).Scan(&sessions); err != nil {
					t.Error(err)
				}
				return [2]int{counter, sessions}
			}
			p = newPasskeyPeers(t, dialect, pk.Options{
				Registration: pk.RegistrationOptions{Extensions: func(c auth.EndpointContext) (protocol.AuthenticationExtensions, error) {
					calls[c.Request.URL.Path]++
					switch c.Request.URL.Query().Get("name") {
					case "refused":
						return protocol.AuthenticationExtensions{}, &auth.APIError{Status: 403, Code: "EXTENSIONS_REFUSED", Message: "Extensions refused"}
					case "sign-in-only":
						return protocol.AuthenticationExtensions{GetCredBlob: true}, nil
					}
					return protocol.AuthenticationExtensions{LargeBlob: protocol.LargeBlobInputs{Support: protocol.LargeBlobSupportRequired}}, nil
				}},
				Authentication: pk.AuthenticationOptions{
					Extensions: func(c auth.EndpointContext) (protocol.AuthenticationExtensions, error) {
						calls[c.Request.URL.Path]++
						if misconfigured {
							return protocol.AuthenticationExtensions{CredProps: true}, nil
						}
						if s, err := c.Auth.GetSession(c.Request.Context(), c.Request.Header); err != nil || s != nil {
							return protocol.AuthenticationExtensions{LargeBlob: protocol.LargeBlobInputs{Read: true}}, err
						}
						return protocol.AuthenticationExtensions{}, nil
					},
					AfterVerification: func(c auth.EndpointContext, v pk.VerifiedAuthentication) error {
						ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
						defer cancel()
						seen = append(seen, v)
						during = append(during, stored(ctx, v.Passkey.ID))
						return refusal
					},
				},
			}, auth.Options{})

			if body, set := p.call(t, p.first, "generate-register-options?name=refused", nil, 403, p.session); body["code"] != "EXTENSIONS_REFUSED" || len(set) != 0 {
				t.Fatal("a refused extension resolver still issued registration options", body)
			}
			if _, set := p.call(t, p.first, "generate-register-options?name=sign-in-only", nil, 500, p.session); len(set) != 0 {
				t.Fatal("registration options carried a sign-in extension")
			}
			key := newSoftwareKey(t)
			register := func(k *softwareKey, outputs map[string]any) map[string]any {
				t.Helper()
				options, set := p.call(t, p.first, "generate-register-options", nil, 200, p.session)
				if want := map[string]any{"credProps": true, "largeBlob": map[string]any{"support": "required"}}; !reflect.DeepEqual(options["extensions"], want) {
					t.Fatalf("registration options lost the resolved extensions: %v", options["extensions"])
				}
				k.handle = options["user"].(map[string]any)["id"].(string)
				resp := k.response(t, options["challenge"].(string), passkeyPeerOrigin, "example.test", 0, true)
				resp["clientExtensionResults"] = outputs
				row, _ := p.call(t, p.second, "verify-registration", map[string]any{"response": resp}, 200, set[0], p.session)
				return row
			}
			// The browser client sends no client extension outputs, so a
			// required large blob is not checked against them.
			row := register(key, map[string]any{})
			other := register(newSoftwareKey(t), map[string]any{"largeBlob": map[string]any{"supported": false}, "hmacCreateSecret": true})
			if row["userId"] != p.owner.User.ID || other["userId"] != p.owner.User.ID {
				t.Fatal("an extension output the server did not request refused the registration", row, other)
			}

			count := uint32(0)
			login := func(signedIn bool, outputs map[string]any, status int) (map[string]any, []*http.Cookie) {
				t.Helper()
				var cookies []*http.Cookie
				if signedIn {
					cookies = append(cookies, p.session)
				}
				options, set := p.call(t, p.first, "generate-authenticate-options", nil, 200, cookies...)
				// The options name the relying party, prefer user verification,
				// carry the other runtime's 60-second timeout and a fresh
				// challenge in one five-minute cookie, and list the caller's
				// keys only when signed in.
				challengeCookie(t, set)
				if options["rpId"] != "example.test" || options["userVerification"] != "preferred" || options["timeout"] != 60000.0 || len(options["challenge"].(string)) < 22 {
					t.Fatalf("unexpected sign-in options: %v", options)
				}
				allowed, listed := options["allowCredentials"]
				if signedIn {
					wantAllowed := []any{
						map[string]any{"type": "public-key", "id": row["credentialID"], "transports": []any{"internal"}},
						map[string]any{"type": "public-key", "id": other["credentialID"], "transports": []any{"internal"}},
					}
					// Keys registered in the same millisecond list in either order.
					byID := func(list any) []any {
						items, _ := list.([]any)
						items = slices.Clone(items)
						slices.SortFunc(items, func(a, b any) int {
							return strings.Compare(fmt.Sprint(a.(map[string]any)["id"]), fmt.Sprint(b.(map[string]any)["id"]))
						})
						return items
					}
					if !reflect.DeepEqual(byID(allowed), byID(wantAllowed)) {
						t.Fatalf("the signed-in caller's keys were not listed: %v", allowed)
					}
				} else if listed {
					t.Fatalf("a signed-out caller was told about keys: %v", allowed)
				}
				var want any
				if signedIn {
					want = map[string]any{"largeBlob": map[string]any{"read": true}}
				}
				if !reflect.DeepEqual(options["extensions"], want) {
					t.Fatalf("a signed-out sign-in received the signed-in caller's extensions: %v", options["extensions"])
				}
				count++
				resp := key.response(t, options["challenge"].(string), passkeyPeerOrigin, "example.test", count, false)
				resp["clientExtensionResults"] = outputs
				return p.call(t, p.second, "verify-authentication", map[string]any{"response": resp}, status, set[0])
			}
			blob := map[string]any{"largeBlob": map[string]any{"blob": "AQID"}}
			written := map[string]any{"largeBlob": map[string]any{"written": true}}
			signed, _ := login(true, written, 200)
			if signed["user"].(map[string]any)["id"] != p.owner.User.ID {
				t.Fatal("a client extension output refused the owner's sign-in", signed)
			}
			key.noUV = true
			login(false, blob, 200)
			key.noUV = false
			response := map[string]any{}
			if len(seen) == 2 {
				_ = json.Unmarshal(seen[0].Response, &response)
			}
			if len(seen) != 2 || seen[0].Passkey.ID != row["id"] || seen[0].Passkey.UserID != p.owner.User.ID || seen[0].Passkey.Counter != 0 || seen[0].Credential.Authenticator.SignCount != 1 ||
				!bytes.Equal(seen[0].Credential.ID, key.id) || during[0] != [2]int{0, 1} || !reflect.DeepEqual(response["clientExtensionResults"], written) || !seen[0].UserVerified || seen[1].UserVerified {
				t.Fatal("AfterVerification did not see the verified assertion before it was saved", len(seen), during)
			}
			refuse := func(err error, status int, code string) {
				t.Helper()
				refusal = err
				defer func() { refusal = nil }()
				before := stored(ctx, row["id"].(string))
				body, set := login(false, map[string]any{}, status)
				for _, c := range set {
					if c.MaxAge > 0 {
						t.Fatal("a refused sign-in set a session cookie")
					}
				}
				if body["code"] != code || stored(ctx, row["id"].(string)) != before {
					t.Fatal("a refused sign-in saved its counter or issued a session", body, before)
				}
			}
			refuse(&auth.APIError{Status: 403, Code: "SIGN_IN_PAUSED", Message: "Sign-in is paused"}, 403, "SIGN_IN_PAUSED")
			refuse(errors.New("audit log unavailable"), 400, "AUTHENTICATION_FAILED")
			login(false, map[string]any{}, 200)
			if len(seen) != 5 || stored(ctx, row["id"].(string)) != [2]int{int(count), 4} {
				t.Fatal("the counter a refused sign-in carried was not accepted later", len(seen), stored(ctx, row["id"].(string)))
			}

			misconfigured = true
			if _, set := p.call(t, p.first, "generate-authenticate-options", nil, 500); len(set) != 0 {
				t.Fatal("a registration-only input reached sign-in options")
			}
			misconfigured = false
			if calls["/api/auth/passkey/generate-register-options"] != 4 || calls["/api/auth/passkey/generate-authenticate-options"] != 6 {
				t.Fatal("the extension resolvers did not see each options request", calls)
			}
		})
	}
}

// The challenge cookie is <CookiePrefix>.passkey_challenge, and the core
// cookie override renames it for both ceremonies.
func TestPasskeyChallengeCookieName(t *testing.T) {
	ceremonyCookie := func(t *testing.T, set []*http.Cookie, name string) *http.Cookie {
		t.Helper()
		if len(set) != 1 || set[0].Name != name || set[0].MaxAge != 300 {
			t.Fatalf("the challenge cookie was %v, want %s", set, name)
		}
		return set[0]
	}
	prefixed := newPasskeyPeers(t, "sqlite", pk.Options{}, auth.Options{CookiePrefix: "company"})
	_, set := prefixed.call(t, prefixed.first, "generate-authenticate-options", nil, 200)
	ceremonyCookie(t, set, "__Secure-company.passkey_challenge")

	p := newPasskeyPeers(t, "sqlite", pk.Options{}, auth.Options{Cookies: map[string]auth.CookieOptions{"passkey_challenge": {Name: "app-passkey"}}})
	options, set := p.call(t, p.first, "generate-register-options", nil, 200, p.session)
	challenge := ceremonyCookie(t, set, "__Secure-app-passkey")
	key := newSoftwareKey(t)
	key.handle = options["user"].(map[string]any)["id"].(string)
	p.call(t, p.second, "verify-registration", map[string]any{"response": key.response(t, options["challenge"].(string), passkeyPeerOrigin, "example.test", 0, true)}, 200, challenge, p.session)

	options, set = p.call(t, p.first, "generate-authenticate-options", nil, 200)
	challenge = ceremonyCookie(t, set, "__Secure-app-passkey")
	payload := map[string]any{"response": key.response(t, options["challenge"].(string), passkeyPeerOrigin, "example.test", 1, false)}
	renamed := *challenge
	renamed.Name = "__Secure-authn.passkey_challenge"
	if body, _ := p.call(t, p.second, "verify-authentication", payload, 400, &renamed); body["code"] != "CHALLENGE_NOT_FOUND" {
		t.Fatal("the default cookie name redeemed a renamed challenge", body)
	}
	if signed, _ := p.call(t, p.second, "verify-authentication", payload, 200, challenge); signed["user"].(map[string]any)["id"] != p.owner.User.ID {
		t.Fatal("the renamed challenge cookie did not complete sign-in", signed)
	}
}

// With required user verification, set through AuthenticatorSelection or
// RequireUserVerification, a registration or sign-in without the
// verification flag is refused and stores or issues nothing; a verified
// key passes. Preferred and discouraged accept both.
func TestPasskeyUserVerificationEnforced(t *testing.T) {
	for _, tc := range []struct {
		name     string
		options  pk.Options
		required bool
	}{
		{"required selection", pk.Options{AuthenticatorSelection: pk.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}}, true},
		{"require flag", pk.Options{RequireUserVerification: true}, true},
		{"preferred", pk.Options{}, false},
		{"discouraged", pk.Options{AuthenticatorSelection: pk.AuthenticatorSelection{UserVerification: protocol.VerificationDiscouraged}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPasskeyPeers(t, "sqlite", tc.options, auth.Options{})
			refused := func(status int) int {
				if tc.required {
					return 400
				}
				return status
			}
			register := func(k *softwareKey, status int) map[string]any {
				t.Helper()
				options, set := p.call(t, p.first, "generate-register-options", nil, 200, p.session)
				k.handle = options["user"].(map[string]any)["id"].(string)
				resp := k.response(t, options["challenge"].(string), passkeyPeerOrigin, "example.test", 0, true)
				body, _ := p.call(t, p.second, "verify-registration", map[string]any{"response": resp}, status, set[0], p.session)
				return body
			}
			unverified := newSoftwareKey(t)
			unverified.noUV = true
			if body := register(unverified, refused(200)); tc.required && body["code"] != "FAILED_TO_VERIFY_REGISTRATION" {
				t.Fatal("an unverified registration answered", body)
			}
			listed, _ := p.call(t, p.first, "list-user-passkeys", nil, 200, p.session)
			if want := map[bool]int{true: 0, false: 1}[tc.required]; len(listed["items"].([]any)) != want {
				t.Fatalf("%d passkeys stored, want %d", len(listed["items"].([]any)), want)
			}
			key := newSoftwareKey(t)
			register(key, 200)
			count := uint32(0)
			login := func(status int) (map[string]any, []*http.Cookie) {
				t.Helper()
				options, set := p.call(t, p.first, "generate-authenticate-options", nil, 200)
				count++
				resp := key.response(t, options["challenge"].(string), passkeyPeerOrigin, "example.test", count, false)
				return p.call(t, p.second, "verify-authentication", map[string]any{"response": resp}, status, set[0])
			}
			key.noUV = true
			body, set := login(refused(200))
			if tc.required {
				if body["code"] != "AUTHENTICATION_FAILED" {
					t.Fatal("an unverified sign-in answered", body)
				}
				for _, c := range set {
					if strings.HasSuffix(c.Name, "session_token") && c.MaxAge >= 0 {
						t.Fatal("an unverified sign-in issued a session")
					}
				}
			}
			key.noUV = false
			if body, _ := login(200); body["user"] == nil {
				t.Fatal("a verified sign-in returned no user", body)
			}
		})
	}
}

// A registration or sign-in whose authenticator data names another relying
// party is refused, and nothing is stored or issued. The relying-party ID
// and name are required rather than derived from the deployment.
func TestPasskeyRefusesAnotherRPID(t *testing.T) {
	for _, missing := range []pk.Options{
		{RPName: "Test", Origins: []string{passkeyPeerOrigin}},
		{RPID: "example.test", Origins: []string{passkeyPeerOrigin}},
	} {
		if _, err := pk.New(missing); err == nil {
			t.Fatalf("passkey.New accepted %+v", missing)
		}
	}
	p := newPasskeyPeers(t, "sqlite", pk.Options{}, auth.Options{})
	register := func(k *softwareKey, rp string, status int) map[string]any {
		t.Helper()
		options, set := p.call(t, p.first, "generate-register-options", nil, 200, p.session)
		k.handle = options["user"].(map[string]any)["id"].(string)
		resp := k.response(t, options["challenge"].(string), passkeyPeerOrigin, rp, 0, true)
		body, _ := p.call(t, p.second, "verify-registration", map[string]any{"response": resp}, status, set[0], p.session)
		return body
	}
	if body := register(newSoftwareKey(t), "other.test", 400); body["code"] != "FAILED_TO_VERIFY_REGISTRATION" {
		t.Fatal("a registration for another relying party answered", body)
	}
	if listed, _ := p.call(t, p.first, "list-user-passkeys", nil, 200, p.session); len(listed["items"].([]any)) != 0 {
		t.Fatal("a registration for another relying party stored a passkey")
	}
	key := newSoftwareKey(t)
	register(key, "example.test", 200)
	options, set := p.call(t, p.first, "generate-authenticate-options", nil, 200)
	resp := key.response(t, options["challenge"].(string), passkeyPeerOrigin, "other.test", 1, false)
	body, cookies := p.call(t, p.second, "verify-authentication", map[string]any{"response": resp}, 400, set[0])
	if body["code"] != "AUTHENTICATION_FAILED" {
		t.Fatal("a sign-in for another relying party answered", body)
	}
	for _, c := range cookies {
		if strings.HasSuffix(c.Name, "session_token") && c.MaxAge >= 0 {
			t.Fatal("a sign-in for another relying party issued a session")
		}
	}
}

// challengeCookie checks that options set exactly one Secure, HttpOnly
// challenge cookie that lives five minutes.
func challengeCookie(t *testing.T, set []*http.Cookie) {
	t.Helper()
	if len(set) != 1 || !set[0].Secure || !set[0].HttpOnly || set[0].MaxAge != 300 {
		t.Fatalf("expected one five-minute challenge cookie, got %v", set)
	}
}

// Registration options carry the relying party, the signed-in user's email
// as the WebAuthn name unless ?name overrides it, EdDSA, ES256 and RS256,
// no attestation, a 60-second timeout and the default selection, as the
// other runtime sends them.
func TestPasskeyRegistrationOptions(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			p := newPasskeyPeers(t, dialect, pk.Options{}, auth.Options{})
			options, set := p.call(t, p.first, "generate-register-options", nil, 200, p.session)
			challengeCookie(t, set)
			user := options["user"].(map[string]any)
			if !reflect.DeepEqual(options["rp"], map[string]any{"id": "example.test", "name": "Test"}) || user["name"] != "owner@example.test" || user["displayName"] != "owner@example.test" || user["id"] == "" {
				t.Fatalf("unexpected relying party or user: %v %v", options["rp"], user)
			}
			params := []any{map[string]any{"type": "public-key", "alg": -8.0}, map[string]any{"type": "public-key", "alg": -7.0}, map[string]any{"type": "public-key", "alg": -257.0}}
			if !reflect.DeepEqual(options["pubKeyCredParams"], params) || options["timeout"] != 60000.0 || options["attestation"] != "none" {
				t.Fatalf("unexpected algorithms, timeout or attestation: %v %v %v", options["pubKeyCredParams"], options["timeout"], options["attestation"])
			}
			selection := map[string]any{"residentKey": "preferred", "requireResidentKey": false, "userVerification": "preferred"}
			if !reflect.DeepEqual(options["authenticatorSelection"], selection) || !reflect.DeepEqual(options["extensions"], map[string]any{"credProps": true}) {
				t.Fatalf("unexpected selection or extensions: %v %v", options["authenticatorSelection"], options["extensions"])
			}
			if excluded, ok := options["excludeCredentials"].([]any); ok && len(excluded) != 0 {
				t.Fatalf("a user without keys had keys excluded: %v", excluded)
			}
			named, _ := p.call(t, p.first, "generate-register-options?name=Laptop&authenticatorAttachment=platform", nil, 200, p.session)
			if u := named["user"].(map[string]any); u["name"] != "Laptop" || u["displayName"] != "owner@example.test" || u["id"] != user["id"] ||
				named["authenticatorSelection"].(map[string]any)["authenticatorAttachment"] != "platform" {
				t.Fatalf("the name or attachment was not applied: %v %v", u, named["authenticatorSelection"])
			}
			if _, set := p.call(t, p.first, "generate-register-options", nil, 401); len(set) != 0 {
				t.Fatal("a signed-out caller got a challenge")
			}
			if body, set := p.call(t, p.first, "generate-register-options?authenticatorAttachment=roaming", nil, 400, p.session); body["code"] != "VALIDATION_ERROR" || len(set) != 0 {
				t.Fatal("an unknown attachment was accepted", body)
			}
			key := newSoftwareKey(t)
			key.handle = user["id"].(string)
			resp := key.response(t, options["challenge"].(string), passkeyPeerOrigin, "example.test", 0, true)
			row, _ := p.call(t, p.second, "verify-registration", map[string]any{"response": resp}, 200, set[0], p.session)
			if name, named := row["name"]; named && name != nil {
				t.Fatalf("a key registered without a name was given one: %v", row)
			}
			again, set := p.call(t, p.first, "generate-register-options", nil, 200, p.session)
			if want := []any{map[string]any{"type": "public-key", "id": row["credentialID"], "transports": []any{"internal"}}}; !reflect.DeepEqual(again["excludeCredentials"], want) {
				t.Fatalf("the registered key was not excluded: %v", again["excludeCredentials"])
			}
			// The verification body's name is the stored passkey name.
			second := newSoftwareKey(t)
			second.handle = user["id"].(string)
			resp = second.response(t, again["challenge"].(string), passkeyPeerOrigin, "example.test", 0, true)
			laptop, _ := p.call(t, p.second, "verify-registration", map[string]any{"response": resp, "name": "Laptop"}, 200, set[0], p.session)
			listed, _ := p.call(t, p.first, "list-user-passkeys", nil, 200, p.session)
			names := map[any]any{}
			for _, item := range listed["items"].([]any) {
				names[item.(map[string]any)["id"]] = item.(map[string]any)["name"]
			}
			if laptop["name"] != "Laptop" || names[laptop["id"]] != "Laptop" || names[row["id"]] != nil {
				t.Fatalf("the passkey names were not stored: %v %v", laptop, names)
			}
		})
	}
}
