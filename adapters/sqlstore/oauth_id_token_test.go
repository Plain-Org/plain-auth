package sqlstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
	"golang.org/x/oauth2"
)

func TestOpenIDGrantRetry(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) { testOpenIDGrantRetry(t, dialect) })
	}
}

func testOpenIDGrantRetry(t *testing.T, dialect string) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	fields := map[string]auth.UserField{
		"tier":        {Type: auth.FieldString, Column: "plan_tier"},
		"allowClaims": {Type: auth.FieldBoolean, Column: "claims_allowed", ServerOnly: true, Hidden: true},
	}
	s, err := OpenWithAdditionalFields(ctx, dialect, organizationTestDSN(t, dialect), []string{"oauth-provider", "jwt", "admin"}, schema.AdditionalFields{User: fields})
	must(err)
	t.Cleanup(func() { s.Close() })
	write := func(query string, args ...any) {
		t.Helper()
		_, err := s.db.ExecContext(ctx, s.bind(query), args...)
		must(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	start := now.Add(-3 * time.Hour)
	write(`INSERT INTO "user" ("id","email","name","emailVerified","createdAt","updatedAt") VALUES ('person','user@example.test','User',?,?,?)`, true, s.date(start), s.date(start))
	write(`INSERT INTO "session" ("id","token","userId","createdAt","updatedAt","expiresAt") VALUES ('sid','browser','person',?,?,?)`, s.date(start), s.date(start), s.date(now.Add(time.Hour)))
	write(`INSERT INTO "oauthClient" ("id","clientId","tokenEndpointAuthMethod","redirectUris","scopes","enableEndSession") VALUES ('app','app','none',?,?,?)`, `["https://reader.example.test/return"]`, `["openid","offline_access","profile","email"]`, true)
	verifier := oauth2.GenerateVerifier()
	// seed stores a code for app, or for the client named by a client_id
	// pair among extra, with any other query pairs.
	seed := func(code, scopes, claims string, extra ...string) {
		t.Helper()
		query := map[string]string{"client_id": "app", "scope": scopes, "code_challenge": oauth2.S256ChallengeFromVerifier(verifier), "code_challenge_method": "S256", "nonce": "first-nonce"}
		if claims != "" {
			query["claims"] = claims
		}
		for i := 0; i+1 < len(extra); i += 2 {
			query[extra[i]] = extra[i+1]
		}
		b, err := json.Marshal(map[string]any{"type": "authorization_code", "userId": "person", "sessionId": "sid", "query": query})
		must(err)
		write(`INSERT INTO "verification" ("id","identifier","value","createdAt","updatedAt","expiresAt") VALUES (?,?,?,?,?,?)`, rand.Text(), oauth2.S256ChallengeFromVerifier(code), string(b), s.date(now), s.date(now), s.date(now.Add(time.Hour)))
	}
	var beforeRotation func()
	issuer, err := op.New(op.Options{Scopes: []string{"openid", "offline_access", "profile", "email"}, Tokens: op.TokenOptions{GenerateRefreshToken: func(context.Context) (string, error) {
		if beforeRotation != nil {
			beforeRotation()
		}
		return rand.Text(), nil
	}}})
	must(err)
	jwt, err := auth.NewJWT(auth.JWTOptions{})
	must(err)
	var warnings bytes.Buffer
	privatePolicy := errors.New("private membership policy")
	var observedPolicy bool
	host := func(plugins ...auth.Plugin) *auth.Auth {
		h, err := auth.New(auth.Options{Store: s, Logger: slog.New(slog.NewTextHandler(&warnings, nil)),
			OnAPIError: func(_ auth.ErrorContext, err error) error {
				if errors.Is(err, privatePolicy) {
					observedPolicy = true
				}
				return nil
			}, UserAdditionalFields: fields, Secret: strings.Repeat("s", 40), BaseURL: "https://issuer.example.test", Plugins: plugins, RateLimit: new(bool)})
		must(err)
		return h
	}
	h := host(issuer, jwt)
	exchange := func(server *auth.Auth, grant, credential string, status int, problem string) op.DelegatedToken {
		t.Helper()
		form := url.Values{"client_id": {"app"}, "grant_type": {grant}}
		if grant == "authorization_code" {
			form.Set("code", credential)
			form.Set("code_verifier", verifier)
		} else {
			form.Set("refresh_token", credential)
		}
		req := httptest.NewRequest("POST", server.OAuthIssuer()+"/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		server.ServeHTTP(out, req)
		var body struct {
			op.DelegatedToken
			Error string
		}
		must(json.Unmarshal(out.Body.Bytes(), &body))
		if out.Code != status || problem != "" && body.Error != problem {
			t.Fatalf("expected HTTP %d %s, got %d %s", status, problem, out.Code, body.Error)
		}
		if strings.Contains(out.Body.String(), "private membership policy") {
			t.Fatal("exposed private callback error")
		}
		if status != 200 && (body.AccessToken != "" || body.RefreshToken != "" || body.IDToken != "") {
			t.Fatal("unsuccessful exchange disclosed a token")
		}
		return body.DelegatedToken
	}
	keys, err := h.PublicJWKS(ctx)
	must(err)
	keyID := keys.Keys[0].KeyID
	var private string
	must(s.db.QueryRowContext(ctx, s.bind(`SELECT "privateKey" FROM "jwks" WHERE "id"=?`), keyID).Scan(&private))
	setKey := func(value string) { write(`UPDATE "jwks" SET "privateKey"=? WHERE "id"=?`, value, keyID) }
	// The issuer owns every protocol claim.
	protocolClaims := []string{"acr", "amr", "at_hash", "aud", "auth_time", "azp", "c_hash", "exp", "iat", "iss", "jti", "nbf", "nonce", "s_hash", "sid", "sub"}
	// The ID token always says acr "0", and profile and email claims go to
	// UserInfo rather than the ID token.
	noProfile := func(claims map[string]any) {
		t.Helper()
		if claims["acr"] != "0" {
			t.Fatal("the ID token did not say acr 0", claims["acr"])
		}
		for _, name := range []string{"name", "picture", "given_name", "family_name", "email_verified"} {
			if _, ok := claims[name]; ok {
				t.Fatal("a profile claim reached the ID token", name, claims)
			}
		}
	}
	verify := func(tokens op.DelegatedToken, nonce, sid any) {
		t.Helper()
		claims, err := h.VerifyJWT(ctx, tokens.IDToken, auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "app", Subject: "person"})
		must(err)
		if claims["auth_time"] != float64(start.Unix()) || claims["nonce"] != nonce || claims["sid"] != sid || tokens.AccessToken == "" {
			t.Fatal("wrong session or original authentication time on ID token", claims)
		}
		noProfile(claims)
	}
	seed("impossible", "openid", `{"id_token":{"acr":{"essential":true,"value":"2"}}}`)
	exchange(h, "authorization_code", "impossible", 400, "invalid_grant")
	seed("single", "openid", "")
	exchange(host(issuer), "authorization_code", "single", 501, "server_error")
	setKey(`"unavailable"`)
	exchange(h, "authorization_code", "single", 500, "")
	setKey(private)
	verify(exchange(h, "authorization_code", "single", 200, ""), "first-nonce", "sid")
	// Granted profile and email scopes still leave the ID token without
	// profile or email claims, which UserInfo returns instead.
	write(`UPDATE "user" SET "name"='Ada Lovelace',"image"='https://example.test/ada.png' WHERE "id"='person'`)
	seed("profiled", "openid profile email", "")
	profiled := exchange(h, "authorization_code", "profiled", 200, "")
	verify(profiled, "first-nonce", "sid")
	if granted, err := h.VerifyJWT(ctx, profiled.IDToken, auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "app", Subject: "person"}); err != nil {
		t.Fatal(err)
	} else if _, ok := granted["email"]; ok {
		t.Fatal("an email claim reached the ID token", granted)
	}
	req := httptest.NewRequest("GET", h.OAuthIssuer()+"/oauth2/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+profiled.AccessToken)
	out := httptest.NewRecorder()
	h.ServeHTTP(out, req)
	var profile map[string]any
	must(json.Unmarshal(out.Body.Bytes(), &profile))
	if out.Code != 200 || profile["name"] != "Ada Lovelace" || profile["given_name"] != "Ada" || profile["picture"] != "https://example.test/ada.png" || profile["email"] != "user@example.test" || profile["email_verified"] != true {
		t.Fatal("UserInfo did not return the profile and email claims", out.Code, profile)
	}
	write(`UPDATE "user" SET "name"='User',"image"=NULL WHERE "id"='person'`)
	if doc, err := op.GetOpenIDConfig(h); err != nil || !slices.Equal(doc.ACRValuesSupported, []string{"0"}) {
		t.Fatal("discovery did not advertise acr 0 only", doc.ACRValuesSupported, err)
	}
	// Other acr_values still get acr "0"; an essential acr that does not
	// allow "0" is refused on the redirect with access_denied.
	seed("leveled", "openid", "", "acr_values", "1")
	verify(exchange(h, "authorization_code", "leveled", 200, ""), "first-nonce", "sid")
	essential := url.Values{"client_id": {"app"}, "response_type": {"code"}, "redirect_uri": {"https://reader.example.test/return"}, "scope": {"openid"}, "state": {"acr"},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "claims": {`{"id_token":{"acr":{"essential":true,"values":["1"]}}}`}}
	req = httptest.NewRequest("GET", h.OAuthIssuer()+"/oauth2/authorize?"+essential.Encode(), nil)
	req.AddCookie(h.SessionCookie("browser", true))
	out = httptest.NewRecorder()
	h.ServeHTTP(out, req)
	denied, err := url.Parse(out.Header().Get("Location"))
	must(err)
	if out.Code != 302 || denied.Host != "reader.example.test" || denied.Query().Get("error") != "access_denied" || denied.Query().Get("state") != "acr" {
		t.Fatal("an essential acr other than 0 was not denied on the redirect", out.Code, out.Body.String(), denied)
	}

	// A change to the client's logout policy invalidates the prepared ID token.
	seed("offline", "openid offline_access", "")
	beforeRotation = func() { write(`UPDATE "oauthClient" SET "enableEndSession"=? WHERE "id"='app'`, false) }
	exchange(h, "authorization_code", "offline", 400, "invalid_grant")
	beforeRotation = nil
	write(`UPDATE "oauthClient" SET "enableEndSession"=? WHERE "id"='app'`, true)
	parent := exchange(h, "authorization_code", "offline", 200, "")
	verify(parent, "first-nonce", "sid")
	setKey(`"unavailable"`)
	exchange(h, "refresh_token", parent.RefreshToken, 500, "")
	setKey(private)
	// Expiry during signing must never publish an ID token tied to the old session.
	beforeRotation = func() { write(`UPDATE "session" SET "expiresAt"=? WHERE "id"='sid'`, s.date(now.Add(-time.Minute))) }
	exchange(h, "refresh_token", parent.RefreshToken, 400, "invalid_grant")
	beforeRotation = nil
	verify(exchange(h, "refresh_token", parent.RefreshToken, 200, ""), nil, nil)
	for _, table := range []string{"oauthAccessToken", "oauthRefreshToken"} {
		var count int
		must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "`+table+`" WHERE "authorizationCodeId"=?`), oauth2.S256ChallengeFromVerifier("offline")).Scan(&count))
		if count != 2 {
			t.Fatalf("%s has %d records for two successful exchanges", table, count)
		}
	}
	// Claims callbacks can complete independent store work without holding the grant locks.
	write(`UPDATE "session" SET "expiresAt"=? WHERE "id"='sid'`, s.date(now.Add(time.Hour)))
	write(`UPDATE "user" SET "plan_tier"='reader',"claims_allowed"=? WHERE "id"='person'`, true)
	write(`UPDATE "oauthClient" SET "subjectType"='pairwise',"metadata"=? WHERE "id"='app'`, `{"version":1,"custom":{"large":9007199254740993}}`)
	var duringClaims func()
	var inputs []op.IDTokenClaimsInput
	var expectAdmin bool
	var noMetadata bool
	custom, err := op.New(op.Options{PairwiseSecret: strings.Repeat("p", 32), Tokens: op.TokenOptions{CustomIDTokenClaims: func(ctx context.Context, in op.IDTokenClaimsInput) (map[string]any, error) {
		if duringClaims != nil {
			duringClaims()
		}
		inputs = append(inputs, in)
		if string(in.UserFields["allowClaims"]) != "true" {
			return nil, privatePolicy
		}
		if (in.User.AdminUserFields != nil) != expectAdmin {
			t.Fatal("received admin data outside the installed schema")
		}
		if _, present := in.UserFields["banReason"]; present != expectAdmin {
			t.Fatal("admin attribute did not match the active plugin")
		}
		if (in.Metadata == nil) != noMetadata {
			t.Fatal("wrong metadata presence", in.Metadata)
		}
		if in.User.ID != "person" || !slices.Contains(in.Scopes, "openid") {
			t.Fatal("invalid callback identity or scope", in.User.ID, in.Scopes)
		}
		if _, present := in.User.AdditionalField("allowClaims"); present {
			t.Fatal("hidden field on public profile")
		}
		if value, ok := in.User.AdditionalField("tier"); !ok || value == "" {
			t.Fatal("missing logical profile field")
		}
		out := map[string]any{"https://app.example/tier": in.UserFields["tier"], "app_version": in.Metadata["version"], "custom": in.Metadata["custom"], "email": in.User.Email}
		for _, name := range protocolClaims {
			out[name] = "wrong"
		}
		in.Scopes[0] = "mutated"
		delete(in.Metadata, "version")
		return out, nil
	}}})
	must(err)
	customHost := host(custom, jwt)
	seed("claims-code", "openid offline_access", "")
	duringClaims = func() { write(`UPDATE "user" SET "plan_tier"='writer' WHERE "id"='person'`) }
	exchange(customHost, "authorization_code", "claims-code", 400, "invalid_grant")
	duringClaims = nil
	first := exchange(customHost, "authorization_code", "claims-code", 200, "")
	// The pairwise subject is the HMAC of the first redirect host and the
	// account ID under the pairwise secret.
	var redirects string
	must(s.db.QueryRowContext(ctx, s.bind(`SELECT "redirectUris" FROM "oauthClient" WHERE "id"='app'`)).Scan(&redirects))
	var uris []string
	must(json.Unmarshal([]byte(redirects), &uris))
	sector, err := url.Parse(uris[0])
	must(err)
	mac := hmac.New(sha256.New, []byte(strings.Repeat("p", 32)))
	mac.Write([]byte(sector.Host + ".person"))
	pairwise := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	inspect := func(tok op.DelegatedToken, tier string, version float64) {
		t.Helper()
		claims, err := h.VerifyJWT(ctx, tok.IDToken, auth.JWTVerifyOptions{Issuer: h.OAuthIssuer(), Audience: "app"})
		must(err)
		if claims["sub"] != pairwise {
			t.Fatal("the pairwise subject is not the HMAC of the sector and the account:", claims["sub"], pairwise)
		}
		noProfile(claims)
		for _, name := range protocolClaims {
			if claims[name] == "wrong" {
				t.Fatal("the host set a protocol claim", name, claims)
			}
		}
		if claims["https://app.example/tier"] != tier || claims["app_version"] != version || claims["email"] != "user@example.test" || claims["sub"] == "person" || claims["sub"] == "wrong" || claims["sid"] != "sid" || claims["at_hash"] == "wrong" || claims["amr"] != nil || claims["allowClaims"] != nil {
			t.Fatal("incorrect custom or protected claim", claims)
		}
	}
	inspect(first, "writer", 1)
	write(`UPDATE "user" SET "claims_allowed"=? WHERE "id"='person'`, false)
	exchange(customHost, "refresh_token", first.RefreshToken, 500, "")
	write(`UPDATE "user" SET "plan_tier"='editor',"claims_allowed"=? WHERE "id"='person'`, true)
	duringClaims = func() {
		encoded, err := json.Marshal(`{"version":2,"custom":{"large":9007199254740993}}`)
		must(err)
		write(`UPDATE "oauthClient" SET "metadata"=? WHERE "id"='app'`, string(encoded))
	}
	exchange(customHost, "refresh_token", first.RefreshToken, 400, "invalid_grant")
	duringClaims = nil
	second := exchange(customHost, "refresh_token", first.RefreshToken, 200, "")
	inspect(second, "editor", 2)
	if len(inputs) != 5 {
		t.Fatalf("callback ran %d times for five prepared exchanges", len(inputs))
	}

	admin, err := auth.NewAdmin(auth.AdminOptions{})
	must(err)
	withAdmin := host(custom, jwt, admin)
	expectAdmin = true
	noMetadata = true
	write(`UPDATE "oauthClient" SET "metadata"=NULL WHERE "id"='app'`)
	write(`UPDATE "user" SET "role"='admin' WHERE "id"='person'`)
	seed("active-schema", "openid", "")
	exchange(withAdmin, "authorization_code", "active-schema", 200, "")
	if inputs[len(inputs)-1].User.Role != "admin" {
		t.Fatal("enabled admin role missing from callback")
	}

	if !observedPolicy || !strings.Contains(warnings.String(), strings.Join(protocolClaims, " ")) || strings.Contains(warnings.String(), "wrong") || strings.Contains(warnings.String(), "private membership policy") {
		t.Fatal("missing server diagnostics or private value in warning")
	}

	// Without the jwt plugin, a confidential client's ID token is signed
	// with HS256 keyed by its secret, discovery lists HS256 without a key
	// set, and a public client gets no ID token.
	unsigned := op.Options{Scopes: []string{"openid", "offline_access"}, PairwiseSecret: strings.Repeat("p", 32), DisableJWTPlugin: true}
	secretIssuer, err := op.New(unsigned)
	must(err)
	secretHost := host(secretIssuer)
	doc, err := op.GetOpenIDConfig(secretHost)
	must(err)
	if !slices.Equal(doc.IDTokenSigningAlgorithms, []string{"HS256"}) || doc.JWKSURI != "" {
		t.Fatal("discovery did not advertise HS256 without a key set", doc.IDTokenSigningAlgorithms, doc.JWKSURI)
	}
	manager, err := op.NewClientManager(secretHost, s, unsigned)
	must(err)
	confidential, err := manager.CreateClient(ctx, map[string][]string{"Cookie": {secretHost.SessionCookie("browser", true).String()}},
		op.ClientCreation{RegistrationMetadata: op.RegistrationMetadata{RedirectURIs: []string{"https://reader.example.test/return"}, TokenEndpointAuthMethod: "client_secret_post", Scope: "openid"}})
	must(err)
	seed("secret-signed", "openid", "", "client_id", confidential.ClientID)
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {confidential.ClientID}, "client_secret": {confidential.ClientSecret}, "code": {"secret-signed"}, "code_verifier": {verifier}}
	req = httptest.NewRequest("POST", secretHost.OAuthIssuer()+"/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	out = httptest.NewRecorder()
	secretHost.ServeHTTP(out, req)
	var signed op.DelegatedToken
	must(json.Unmarshal(out.Body.Bytes(), &signed))
	parts := strings.Split(signed.IDToken, ".")
	if out.Code != 200 || len(parts) != 3 {
		t.Fatal("a confidential client got no secret-signed ID token", out.Code, out.Body.String())
	}
	keyed := hmac.New(sha256.New, []byte(confidential.ClientSecret))
	keyed.Write([]byte(parts[0] + "." + parts[1]))
	if header, _ := base64.RawURLEncoding.DecodeString(parts[0]); string(header) != `{"alg":"HS256"}` || base64.RawURLEncoding.EncodeToString(keyed.Sum(nil)) != parts[2] {
		t.Fatal("the ID token was not signed with the client secret", string(header))
	}
	seed("public-secretless", "openid", "")
	if public := exchange(secretHost, "authorization_code", "public-secretless", 200, ""); public.AccessToken == "" || public.IDToken != "" {
		t.Fatal("a public client got an ID token without the jwt plugin", public)
	}
}
