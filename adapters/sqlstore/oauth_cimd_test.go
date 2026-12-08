package sqlstore

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/cimd"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
	jose "github.com/go-jose/go-jose/v4"
)

// documents serves metadata documents and key sets by URL and counts the
// fetches of each.
type documents struct {
	mu      sync.Mutex
	bodies  map[string]string
	fetched map[string]int
}

func (d *documents) RoundTrip(r *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fetched[r.URL.String()]++
	body, ok := d.bodies[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	}
	h := http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}, nil
}

func (d *documents) set(url, body string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bodies[url] = body
}

func (d *documents) count(url string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.fetched[url]
}

// A client identified by its metadata document authorizes, consents,
// exchanges a code with PKCE, reads UserInfo and refreshes; a refetched
// document replaces its fields and keeps the server-owned flags; a
// private_key_jwt client's same-origin jwks_uri authenticates; a local https
// client is never fetched; a document for another URL is refused; and the
// issuer advertises metadata documents, on SQLite, PostgreSQL and MySQL.
func TestCIMDClients(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			s, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"oauth-provider", "jwt"}, schema.Options{})
			must(err)
			t.Cleanup(func() { s.Close() })
			write := func(q string, args ...any) {
				t.Helper()
				_, err := s.db.ExecContext(ctx, s.bind(q), args...)
				must(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			write(`INSERT INTO "user" ("id","name","email","emailVerified","createdAt","updatedAt") VALUES ('owner','Owner','owner@example.test',?,?,?)`, true, s.date(now), s.date(now))
			write(`INSERT INTO "session" ("id","userId","token","createdAt","updatedAt","expiresAt") VALUES ('sid','owner','browser',?,?,?)`, s.date(now), s.date(now), s.date(now.Add(time.Hour)))
			const app = "https://app.example.test/client.json"
			docs := &documents{bodies: map[string]string{}, fetched: map[string]int{}}
			docs.set(app, `{"client_id":"`+app+`","client_name":"Doc App","redirect_uris":["http://127.0.0.1:41234/cb"],"grant_types":["authorization_code","refresh_token"]}`)
			discovery, err := cimd.NewClientDiscovery(cimd.Options{Transport: docs})
			must(err)
			p, err := op.New(op.Options{Scopes: []string{"openid", "offline_access", "read"}, Extensions: []op.Extension{{ClientDiscoveries: []op.ClientDiscovery{discovery}}},
				Authorization: op.BrowserAuthorizationOptions{LoginPage: "/login", ConsentPage: "/consent"}, PairwiseSecret: strings.Repeat("p", 32)})
			must(err)
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			const base = "https://issuer.example.test"
			off := false
			h, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("d", 40), Plugins: []auth.Plugin{p, signing}, Store: s, RateLimit: &off})
			must(err)
			verifier := strings.Repeat("v", 64)
			sum := sha256.Sum256([]byte(verifier))
			authorize := func(clientID string) (int, url.Values) {
				t.Helper()
				q := url.Values{"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {"http://127.0.0.1:41234/cb"}, "scope": {"openid offline_access read"}, "state": {"s"},
					"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "prompt": {"none"}}
				req := httptest.NewRequest("GET", base+"/api/auth/oauth2/authorize?"+q.Encode(), nil)
				req.AddCookie(h.SessionCookie("browser", true))
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				u, _ := url.Parse(out.Header().Get("Location"))
				values := u.Query()
				values.Set("host", u.Host)
				values.Set("body", out.Body.String())
				return out.Code, values
			}
			post := func(path string, form url.Values) (int, map[string]any) {
				t.Helper()
				req := httptest.NewRequest("POST", base+"/api/auth"+path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body
			}
			// The first authorize stores the client and asks for consent.
			if code, got := authorize(app); code != 302 || got.Get("error") != "consent_required" || docs.count(app) != 1 {
				t.Fatal("the document client was not resolved", code, got)
			}
			var owner string
			var applicationType *string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientDiscoveryId","applicationType" FROM "oauthClient" WHERE "clientId"=?`), app).Scan(&owner, &applicationType))
			if owner != cimd.DiscoveryID || applicationType != nil {
				t.Fatal("the client was not stored for the discovery", owner, applicationType)
			}
			// With consent: a code, a PKCE exchange, UserInfo and a refresh.
			write(`INSERT INTO "oauthConsent" ("id","clientId","userId","scopes","createdAt","updatedAt") VALUES ('approval',?,'owner',?,?,?)`, app, `["openid","offline_access","read"]`, s.date(now), s.date(now))
			_, got := authorize(app)
			status, token := post("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {app}, "code": {got.Get("code")}, "code_verifier": {verifier}, "redirect_uri": {"http://127.0.0.1:41234/cb"}})
			if status != 200 || token["access_token"] == nil || token["id_token"] == nil {
				t.Fatal("the code exchange failed", status, token)
			}
			req := httptest.NewRequest("GET", base+"/api/auth/oauth2/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+token["access_token"].(string))
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != 200 || !strings.Contains(out.Body.String(), `"sub":"owner"`) {
				t.Fatal("UserInfo failed", out.Code, out.Body.String())
			}
			if status, body := post("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {app}, "refresh_token": {token["refresh_token"].(string)}}); status != 200 {
				t.Fatal("the refresh failed", status, body)
			}
			// A refetched document replaces its fields and keeps the server-owned ones.
			write(`UPDATE "oauthClient" SET "skipConsent"=?,"clientCredentialsScopes"=? WHERE "clientId"=?`, true, `["read"]`, app)
			docs.set(app, `{"client_id":"`+app+`","client_name":"Renamed","redirect_uris":["http://127.0.0.1:41234/cb"],"grant_types":["authorization_code","refresh_token"]}`)
			authorize(app)
			var name string
			var skip bool
			var ceiling []byte
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "name","skipConsent","clientCredentialsScopes" FROM "oauthClient" WHERE "clientId"=?`), app).Scan(&name, &skip, &ceiling))
			if name != "Renamed" || !skip || !strings.Contains(string(ceiling), "read") {
				t.Fatal("a refetch did not replace the document fields alone", name, skip, string(ceiling))
			}
			// A refetch clears what the document no longer states, applies the
			// defaults again and keeps the server's settings; a refused
			// document leaves the row unchanged.
			const fields = "https://fields.example.test/client.json"
			docs.set(fields, `{"client_id":"`+fields+`","client_name":"Fields","client_uri":"https://fields.example.test","contacts":["ops@fields.example.test"],`+
				`"post_logout_redirect_uris":["https://fields.example.test/out"],"subject_type":"pairwise","token_endpoint_auth_method":"none",`+
				`"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"dpop_bound_access_tokens":true,"redirect_uris":["http://127.0.0.1:41234/cb"]}`)
			if code, got := authorize(fields); code != 302 || got.Get("error") != "consent_required" {
				t.Fatal("the fields client was not resolved", code, got)
			}
			type row struct {
				name, uri, contacts, postLogout, method, grants, responses, subject, machine, source sql.NullString
				dpop, skip, endSession, pkce                                                         sql.NullBool
				updated                                                                              time.Time
			}
			read := func(clientID string) row {
				t.Helper()
				var r row
				must(s.db.QueryRowContext(ctx, s.bind(`SELECT "name","uri","contacts","postLogoutRedirectUris","tokenEndpointAuthMethod","grantTypes","responseTypes","subjectType",`+
					`"clientCredentialsScopes","clientDiscoveryId","dpopBoundAccessTokens","skipConsent","enableEndSession","requirePKCE","updatedAt" FROM "oauthClient" WHERE "clientId"=?`), clientID).
					Scan(&r.name, &r.uri, &r.contacts, &r.postLogout, &r.method, &r.grants, &r.responses, &r.subject, &r.machine, &r.source, &r.dpop, &r.skip, &r.endSession, &r.pkce, &r.updated))
				return r
			}
			if first := read(fields); !sameJSON(first.machine.String, `[]`) || first.source.String != cimd.DiscoveryID || first.subject.String != "pairwise" || !first.dpop.Bool {
				t.Fatal("the fields client was stored wrongly", first)
			}
			hourAgo := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
			write(`UPDATE "oauthClient" SET "skipConsent"=?,"enableEndSession"=?,"requirePKCE"=?,"clientCredentialsScopes"=?,"updatedAt"=? WHERE "clientId"=?`, true, true, true, `["read"]`, s.date(hourAgo), fields)
			docs.set(fields, `{"client_id":"`+fields+`","redirect_uris":["http://127.0.0.1:41234/cb"]}`)
			authorize(fields)
			refreshed := read(fields)
			if refreshed.name.Valid || refreshed.uri.Valid || refreshed.dpop.Valid || !sameJSON(refreshed.contacts.String, `[]`) || !sameJSON(refreshed.postLogout.String, `[]`) ||
				refreshed.method.String != "none" || !sameJSON(refreshed.grants.String, `["authorization_code"]`) || !sameJSON(refreshed.responses.String, `["code"]`) {
				t.Fatal("a refetch did not clear omitted fields and apply the defaults", refreshed)
			}
			if refreshed.subject.String != "pairwise" || !refreshed.skip.Bool || !refreshed.endSession.Bool || !refreshed.pkce.Bool || !sameJSON(refreshed.machine.String, `["read"]`) ||
				refreshed.source.String != cimd.DiscoveryID || !refreshed.updated.After(hourAgo) {
				t.Fatal("a refetch changed a server-owned field or did not advance updatedAt", refreshed)
			}
			docs.set(fields, `{"client_id":"https://elsewhere.example.test/client.json","client_name":"Elsewhere","redirect_uris":["http://127.0.0.1:41234/cb"]}`)
			if code, got := authorize(fields); code == 302 && got.Get("code") != "" {
				t.Fatal("a mismatched refetch was accepted", code, got)
			}
			if after := read(fields); after.name.Valid || !after.updated.Equal(refreshed.updated) {
				t.Fatal("a refused refetch changed the row", after)
			}
			// Moving a client's keys from inline to a key URI retires the
			// inline key, and dropping authorization_code clears the response
			// types.
			moved := "https://moved.example.test/client.json"
			keyA, keyB := newEd25519(t), newEd25519(t)
			jwks := func(key ed25519.PrivateKey) string {
				set, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), Algorithm: "EdDSA", Use: "sig", KeyID: "k"}}})
				must(err)
				return string(set)
			}
			docs.set(moved, `{"client_id":"`+moved+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks":`+jwks(keyA)+`}`)
			jti := 0
			introspect := func(key ed25519.PrivateKey) (int, map[string]any) {
				t.Helper()
				signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
				must(err)
				jti++
				claims, _ := json.Marshal(map[string]any{"iss": moved, "sub": moved, "aud": base + "/api/auth", "exp": time.Now().Unix() + 60, "jti": fmt.Sprint("moved-", jti)})
				signed, err := signer.Sign(claims)
				must(err)
				compact, _ := signed.CompactSerialize()
				return post("/oauth2/introspect", url.Values{"client_assertion": {compact}, "client_assertion_type": {op.ClientAssertionType}, "token": {"unknown"}})
			}
			if status, body := introspect(keyA); status != 200 {
				t.Fatal("the inline key did not authenticate", status, body)
			}
			docs.set(moved, `{"client_id":"`+moved+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://moved.example.test/jwks"}`)
			docs.set("https://moved.example.test/jwks", jwks(keyB))
			if status, body := introspect(keyA); status != 401 || body["error"] != "invalid_client" {
				t.Fatal("a key removed from the document still authenticated", status, body)
			}
			if status, body := introspect(keyB); status != 200 {
				t.Fatal("the key URI's key did not authenticate", status, body)
			}
			var inline, keyURI, responses sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "jwks","jwksUri","responseTypes" FROM "oauthClient" WHERE "clientId"=?`), moved).Scan(&inline, &keyURI, &responses))
			if inline.Valid || keyURI.String != "https://moved.example.test/jwks" || !sameJSON(responses.String, `[]`) {
				t.Fatal("the moved keys or response types were stored wrongly", inline, keyURI, responses)
			}
			// A private_key_jwt client's keys on its own origin authenticate.
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			set, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, Algorithm: "EdDSA", Use: "sig", KeyID: "k"}}})
			must(err)
			const keyed = "https://keys.example.test/client.json"
			docs.set(keyed, `{"client_id":"`+keyed+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keys.example.test/jwks"}`)
			docs.set("https://keys.example.test/jwks", string(set))
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: priv}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
			must(err)
			claims, _ := json.Marshal(map[string]any{"iss": keyed, "sub": keyed, "aud": base + "/api/auth", "exp": time.Now().Unix() + 60, "jti": "cimd-1"})
			signed, err := signer.Sign(claims)
			must(err)
			assertion, _ := signed.CompactSerialize()
			if status, body := post("/oauth2/introspect", url.Values{"client_assertion": {assertion}, "client_assertion_type": {op.ClientAssertionType}, "token": {"unknown"}}); status != 200 || docs.count("https://keys.example.test/jwks") != 1 {
				t.Fatal("a document client's same-origin keys did not authenticate", status, body)
			}
			// A local https client is never fetched.
			write(`INSERT INTO "oauthClient" ("id","clientId","applicationType","redirectUris","scopes","tokenEndpointAuthMethod") VALUES ('local','https://local.example.test/app','native',?,?,'none')`,
				`["http://127.0.0.1:41234/cb"]`, `["read"]`)
			authorize("https://local.example.test/app")
			if docs.count("https://local.example.test/app") != 0 {
				t.Fatal("a local client's ID was fetched")
			}
			// A document for another URL is refused.
			const wrong = "https://wrong.example.test/client.json"
			docs.set(wrong, `{"client_id":"https://elsewhere.example.test/client.json","redirect_uris":["http://127.0.0.1:41234/cb"]}`)
			if code, got := authorize(wrong); code == 302 && got.Get("host") == "127.0.0.1:41234" || !strings.Contains(got.Get("body"), "does not match the metadata document URL") {
				t.Fatal("a mismatched document was accepted", code, got)
			}
			// The issuer advertises metadata documents.
			raw, _ := h.WellKnownJSON("/.well-known/oauth-authorization-server/api/auth")
			if !strings.Contains(string(raw), `"client_id_metadata_document_supported":true`) {
				t.Fatal("the issuer did not advertise metadata documents", string(raw))
			}
		})
	}
}

// A document client's jwks_uri off its own origin is refused unless it is
// on a trusted origin, which needs no hook, or AllowCrossOriginJWKSURI
// allows it; a hook that refuses or fails keeps the refusal, on SQLite,
// PostgreSQL and MySQL.
func TestCIMDCrossOriginKeys(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			s, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"oauth-provider", "jwt"}, schema.Options{})
			must(err)
			t.Cleanup(func() { s.Close() })
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			set, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, Algorithm: "EdDSA", Use: "sig", KeyID: "k"}}})
			must(err)
			docs := &documents{bodies: map[string]string{}, fetched: map[string]int{}}
			const cross, trusted = "https://cross.example.test/client.json", "https://trusted-keys.example.test/client.json"
			docs.set(cross, `{"client_id":"`+cross+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keyhost.example.test/jwks"}`)
			docs.set(trusted, `{"client_id":"`+trusted+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keystore.example.test/jwks"}`)
			docs.set("https://keyhost.example.test/jwks", string(set))
			docs.set("https://keystore.example.test/jwks", string(set))
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: priv}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
			must(err)
			const base = "https://issuer.example.test"
			n := 0
			trustedOrigins := []string{"https://keystore.example.test"}
			var forRequest func(*http.Request) ([]string, error)
			introspectWith := func(opts cimd.Options, client string) (int, map[string]any) {
				t.Helper()
				opts.Transport = docs
				discovery, err := cimd.NewClientDiscovery(opts)
				must(err)
				p, err := op.New(op.Options{Scopes: []string{"read"}, Extensions: []op.Extension{{ClientDiscoveries: []op.ClientDiscovery{discovery}}}})
				must(err)
				signing, err := auth.NewJWT(auth.JWTOptions{})
				must(err)
				h, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("d", 40), Plugins: []auth.Plugin{p, signing}, Store: s, RateLimit: new(bool),
					TrustedOrigins: trustedOrigins, TrustedOriginsForRequest: forRequest})
				must(err)
				n++
				claims, _ := json.Marshal(map[string]any{"iss": client, "sub": client, "aud": base + "/api/auth", "exp": time.Now().Unix() + 60, "jti": "cross-" + strconv.Itoa(n)})
				signed, err := signer.Sign(claims)
				must(err)
				assertion, _ := signed.CompactSerialize()
				form := url.Values{"client_assertion": {assertion}, "client_assertion_type": {op.ClientAssertionType}, "token": {"unknown"}}
				req := httptest.NewRequest("POST", base+"/api/auth/oauth2/introspect", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				out := httptest.NewRecorder()
				h.ServeHTTP(out, req)
				var body map[string]any
				json.Unmarshal(out.Body.Bytes(), &body)
				return out.Code, body
			}
			introspect := func(hook func(context.Context, string, string) (bool, error), client string) (int, map[string]any) {
				t.Helper()
				return introspectWith(cimd.Options{AllowCrossOriginJWKSURI: hook}, client)
			}
			refused := func(status int, body map[string]any) bool {
				return status >= 400 && strings.Contains(fmt.Sprint(body), "jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin")
			}
			var asked []string
			var mu sync.Mutex
			hook := func(answer bool, fail error) func(context.Context, string, string) (bool, error) {
				return func(_ context.Context, clientID, jwksURI string) (bool, error) {
					mu.Lock()
					asked = append(asked, clientID+" "+jwksURI)
					mu.Unlock()
					return answer, fail
				}
			}
			if status, body := introspect(nil, cross); !refused(status, body) {
				t.Fatal("a cross-origin key set was accepted by default", status, body)
			}
			if status, body := introspect(hook(false, nil), cross); !refused(status, body) {
				t.Fatal("a refusing hook let a cross-origin key set through", status, body)
			}
			if status, body := introspect(hook(true, errors.New("policy down")), cross); !refused(status, body) {
				t.Fatal("a failing hook let a cross-origin key set through", status, body)
			}
			mu.Lock()
			asked = nil
			mu.Unlock()
			if status, body := introspect(hook(true, nil), cross); status != 200 {
				t.Fatal("an allowed cross-origin key set did not authenticate", status, body)
			}
			// The hook is asked at registration and again at the assertion.
			mu.Lock()
			if len(asked) != 2 || asked[1] != cross+" https://keyhost.example.test/jwks" {
				t.Fatal("the hook saw", asked)
			}
			asked = nil
			mu.Unlock()
			// A hook that allows the registration and refuses the assertion
			// keeps the keys unfetched.
			const late, lateKeys = "https://late.example.test/client.json", "https://keyhost2.example.test/jwks"
			docs.set(late, `{"client_id":"`+late+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"`+lateKeys+`"}`)
			docs.set(lateKeys, string(set))
			answers := 0
			status, body := introspect(func(context.Context, string, string) (bool, error) { answers++; return answers == 1, nil }, late)
			if status != 400 || body["error"] != "invalid_client" || body["error_description"] != "client jwks_uri is not trusted" || docs.count(lateKeys) != 0 {
				t.Fatal("a key set the assertion's check refused was used", status, body, docs.count(lateKeys))
			}
			// A refresh the hook now refuses is refused and changes nothing,
			// though the document changed.
			docs.set(cross, `{"client_id":"`+cross+`","client_name":"Renamed","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keyhost.example.test/jwks"}`)
			if status, body := introspect(hook(false, nil), cross); !refused(status, body) {
				t.Fatal("a refresh the hook refused was accepted", status, body)
			}
			var keyURI string
			var name sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "jwksUri","name" FROM "oauthClient" WHERE "clientId"=?`), cross).Scan(&keyURI, &name))
			if keyURI != "https://keyhost.example.test/jwks" || name.Valid {
				t.Fatal("a refused refresh changed the stored client", keyURI, name)
			}
			// An allowed refresh asks the hook, and so does the assertion.
			mu.Lock()
			asked = nil
			mu.Unlock()
			fetches := docs.count(cross)
			if status, body := introspect(hook(true, nil), cross); status != 200 || docs.count(cross) != fetches+1 {
				t.Fatal("an allowed refresh did not authenticate", status, body, docs.count(cross)-fetches)
			}
			mu.Lock()
			if len(asked) != 2 || asked[0] != cross+" https://keyhost.example.test/jwks" {
				t.Fatal("the refresh did not ask the hook", asked)
			}
			mu.Unlock()
			// The other jwks_uri checks run before the hook, which is never
			// asked about a key set they refuse.
			for i, keys := range []string{"http://keyhost.example.test/jwks", "https://user:pass@keyhost.example.test/jwks", "https://keyhost.example.test/jwks#k", "https://10.0.0.7/jwks"} {
				id := "https://checked" + strconv.Itoa(i) + ".example.test/client.json"
				docs.set(id, `{"client_id":"`+id+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"`+keys+`"}`)
				mu.Lock()
				asked = nil
				mu.Unlock()
				if status, body := introspect(hook(true, nil), id); status < 400 {
					t.Fatal("a key set that fails the other checks was accepted", keys, status, body)
				}
				mu.Lock()
				if len(asked) != 0 {
					t.Fatal("the hook was asked about a key set the other checks refuse", keys, asked)
				}
				mu.Unlock()
			}
			// An administrator setting machine scopes asks the hook again, and
			// a refusal changes nothing.
			now := time.Now().UTC().Truncate(time.Millisecond)
			admin := auth.StoredSession{Session: auth.Session{ID: "admin-s", Token: "admin-t", UserID: "admin", CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
			must(s.CreateUser(ctx, auth.User{ID: "admin", Name: "Admin", Email: "admin@example.test", CreatedAt: now, UpdatedAt: now}, "", &admin))
			manage := func(allow func(context.Context, string, string) (bool, error), client string, scopes []string) error {
				t.Helper()
				discovery, err := cimd.NewClientDiscovery(cimd.Options{Transport: docs, AllowCrossOriginJWKSURI: allow})
				must(err)
				opts := op.Options{Scopes: []string{"read"}, Extensions: []op.Extension{{ClientDiscoveries: []op.ClientDiscovery{discovery}}},
					ClientPrivileges: func(context.Context, op.ClientAccess) (bool, error) { return true, nil }}
				p, err := op.New(opts)
				must(err)
				signing, err := auth.NewJWT(auth.JWTOptions{})
				must(err)
				h, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("d", 40), Plugins: []auth.Plugin{p, signing}, Store: s, RateLimit: new(bool), TrustedOrigins: trustedOrigins})
				must(err)
				manager, err := op.NewClientManager(h, s, opts)
				must(err)
				_, err = manager.SetClientCredentialsScopes(ctx, http.Header{"Cookie": {h.SessionCookie(admin.Token, true).String()}}, client, scopes)
				return err
			}
			mu.Lock()
			asked = nil
			mu.Unlock()
			must(manage(hook(true, nil), cross, []string{"read"}))
			mu.Lock()
			// The manager refreshes the document, which asks once, and the
			// update asks again.
			if len(asked) != 2 || asked[1] != cross+" https://keyhost.example.test/jwks" || docs.count(cross) != fetches+2 {
				t.Fatal("setting machine scopes did not ask the hook", asked, docs.count(cross)-fetches)
			}
			mu.Unlock()
			// A hook that allows the manager's refresh and refuses the update's
			// own check stops the update.
			var problem *auth.OAuthError
			questions := 0
			refuseUpdate := func(context.Context, string, string) (bool, error) { questions++; return questions == 1, nil }
			if err := manage(refuseUpdate, cross, []string{}); !errors.As(err, &problem) || problem.Status != 400 || problem.Code != "invalid_client_metadata" ||
				problem.Description != "jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin" || questions != 2 {
				t.Fatal("a refused hook let an administrator change machine scopes", err, questions)
			}
			var machine []byte
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientCredentialsScopes" FROM "oauthClient" WHERE "clientId"=?`), cross).Scan(&machine))
			if !sameJSON(string(machine), `["read"]`) {
				t.Fatal("a refused update changed the machine scopes", string(machine))
			}
			// A key set on the document's own origin never asks the hook: not at
			// registration, refresh or assertion.
			const same, sameKeys = "https://same.example.test/client.json", "https://same.example.test/jwks"
			docs.set(same, `{"client_id":"`+same+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"`+sameKeys+`"}`)
			docs.set(sameKeys, string(set))
			for range 2 {
				mu.Lock()
				asked = nil
				mu.Unlock()
				if status, body := introspect(hook(false, nil), same); status != 200 {
					t.Fatal("a same-origin key set did not authenticate", status, body)
				}
				mu.Lock()
				if len(asked) != 0 {
					t.Fatal("the hook was asked about a same-origin key set", asked)
				}
				mu.Unlock()
			}
			if docs.count(same) != 2 {
				t.Fatal("the same-origin client was not registered and then refreshed", docs.count(same))
			}
			// Key fetches bypass the document URL check and the fetch budget.
			const own, ownKeys = "https://own.example.test/client.json", "https://own.example.test/jwks"
			docs.set(own, `{"client_id":"`+own+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"`+ownKeys+`"}`)
			docs.set(ownKeys, string(set))
			var checked []string
			budget := cimd.Options{AllowMetadataURL: func(_ context.Context, u string) (bool, error) { checked = append(checked, u); return u == own, nil },
				FetchPolicy: cimd.FetchPolicy{MaxFetchesPerMinute: 1, MaxFetchesPerOriginPerMinute: 1, MaxConcurrentFetches: 1, MaxConcurrentFetchesPerOrigin: 1}}
			if status, body := introspectWith(budget, own); status != 200 || docs.count(ownKeys) != 1 || len(checked) != 1 || checked[0] != own {
				t.Fatal("a key fetch went through the document checks", status, body, docs.count(ownKeys), checked)
			}
			mu.Lock()
			asked = nil
			mu.Unlock()
			// A key set on a trusted origin asks nothing at registration,
			// refresh or assertion, and neither it nor one on the document's
			// own origin asks at an administrator's update.
			for range 2 {
				if status, body := introspect(hook(false, nil), trusted); status != 200 {
					t.Fatal("a key set on a trusted origin did not authenticate", status, body)
				}
			}
			for _, client := range []string{trusted, same} {
				must(manage(hook(false, nil), client, []string{"read"}))
			}
			mu.Lock()
			if len(asked) != 0 || docs.count(trusted) < 2 {
				t.Fatal("the hook was asked about a trusted origin:", asked, docs.count(trusted))
			}
			asked = nil
			mu.Unlock()
			// Only an exact trusted origin counts: a wildcard entry, which
			// another runtime also honours, leaves the key set to the hook.
			const wild = "https://wild-client.example.test/client.json"
			docs.set(wild, `{"client_id":"`+wild+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keys.wild.example.test/jwks"}`)
			docs.set("https://keys.wild.example.test/jwks", string(set))
			trustedOrigins = []string{"https://*.wild.example.test"}
			if status, body := introspect(nil, wild); !refused(status, body) {
				t.Fatal("a wildcard trusted origin let a cross-origin key set through", status, body)
			}
			if status, body := introspect(hook(true, nil), wild); status != 200 {
				t.Fatal("the hook could not allow a key set under a wildcard origin", status, body)
			}
			// Registration and the assertion both ask.
			mu.Lock()
			if len(asked) != 2 || asked[1] != wild+" https://keys.wild.example.test/jwks" {
				t.Fatal("the hook was not asked at registration and assertion under a wildcard origin", asked)
			}
			mu.Unlock()
			// A hook that allows the refresh and refuses the assertion keeps
			// the keys unfetched.
			fetched := docs.count("https://keys.wild.example.test/jwks")
			answers = 0
			status, body = introspect(func(context.Context, string, string) (bool, error) { answers++; return answers == 1, nil }, wild)
			if status != 400 || body["error"] != "invalid_client" || body["error_description"] != "client jwks_uri is not trusted" || docs.count("https://keys.wild.example.test/jwks") != fetched {
				t.Fatal("an assertion under a wildcard origin skipped the hook", status, body)
			}
			// So does an administrator's update.
			questions = 0
			if err := manage(refuseUpdate, wild, []string{"read"}); !errors.As(err, &problem) || problem.Code != "invalid_client_metadata" || questions != 2 {
				t.Fatal("an update under a wildcard origin skipped the hook", err, questions)
			}
			var wildScopes sql.NullString
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "clientCredentialsScopes" FROM "oauthClient" WHERE "clientId"=?`), wild).Scan(&wildScopes))
			if wildScopes.Valid && !sameJSON(wildScopes.String, `[]`) {
				t.Fatal("a refused update set machine scopes", wildScopes.String)
			}
			// An exact origin the request's trusted origins add counts like a
			// configured one.
			forRequest = func(*http.Request) ([]string, error) { return []string{"https://keys.wild.example.test"}, nil }
			mu.Lock()
			asked = nil
			mu.Unlock()
			if status, body := introspect(hook(false, nil), wild); status != 200 {
				t.Fatal("a key set on a per-request trusted origin did not authenticate", status, body)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(asked) != 0 {
				t.Fatal("the hook was asked about a per-request trusted origin", asked)
			}
		})
	}
}

// limitedDocuments serves documents with chosen statuses, types and
// declared lengths.
type limitedDocuments map[string]func() *http.Response

func (d limitedDocuments) RoundTrip(r *http.Request) (*http.Response, error) {
	if respond, ok := d[r.URL.String()]; ok {
		return respond(), nil
	}
	return &http.Response{StatusCode: 404, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
}

// A metadata document over 5 KB, one served as HTML and one behind a
// redirect are refused at authorize, and a jwks_uri key set over 64 KiB,
// declared or streamed, fails the client assertion.
func TestCIMDFetchLimits(t *testing.T) {
	ctx := t.Context()
	s, err := OpenWithOptions(ctx, "sqlite", ":memory:", []string{"oauth-provider", "jwt"}, schema.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, Algorithm: "EdDSA", Use: "sig", KeyID: "k"}}})
	padded := strings.TrimSuffix(string(set), "}") + `,"padding":"` + strings.Repeat("x", 70*1024) + `"}`
	respond := func(status int, contentType, body string, length int64, location string) func() *http.Response {
		return func() *http.Response {
			h := http.Header{"Content-Type": {contentType}}
			if location != "" {
				h.Set("Location", location)
			}
			return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: length}
		}
	}
	doc := func(id string, extra string) string {
		return `{"client_id":"` + id + `","redirect_uris":["http://127.0.0.1:41234/cb"]` + extra + `}`
	}
	const big, page, moved = "https://big.example.test/client.json", "https://page.example.test/client.json", "https://moved.example.test/client.json"
	const streamed, declared = "https://streamed.example.test/client.json", "https://declared.example.test/client.json"
	keyed := func(id, jwks string) string {
		return `{"client_id":"` + id + `","grant_types":["client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"` + jwks + `"}`
	}
	docs := limitedDocuments{
		big:   respond(200, "application/json", doc(big, `,"client_name":"`+strings.Repeat("n", 6000)+`"`), -1, ""),
		page:  respond(200, "text/html", doc(page, ""), -1, ""),
		moved: respond(302, "application/json", "", 0, "https://elsewhere.example.test/client.json"),
		"https://elsewhere.example.test/client.json": respond(200, "application/json", doc(moved, ""), -1, ""),
		streamed:                                 respond(200, "application/json", keyed(streamed, "https://streamed.example.test/jwks"), -1, ""),
		"https://streamed.example.test/jwks":     respond(200, "application/json", padded, -1, ""),
		declared:                                 respond(200, "application/json", keyed(declared, "https://declared.example.test/jwks"), -1, ""),
		"https://declared.example.test/jwks":     respond(200, "application/json", string(set), 70*1024, ""),
		"https://fine.example.test/client.json":  respond(200, "application/json", doc("https://fine.example.test/client.json", ""), -1, ""),
		"https://small.example.test/client.json": respond(200, "application/json", keyed("https://small.example.test/client.json", "https://small.example.test/jwks"), -1, ""),
		"https://small.example.test/jwks":        respond(200, "application/json", string(set), -1, ""),
	}
	discovery, err := cimd.NewClientDiscovery(cimd.Options{Transport: docs})
	if err != nil {
		t.Fatal(err)
	}
	p, err := op.New(op.Options{Scopes: []string{"openid", "read"}, Extensions: []op.Extension{{ClientDiscoveries: []op.ClientDiscovery{discovery}}},
		Authorization: op.BrowserAuthorizationOptions{LoginPage: "/login", ConsentPage: "/consent"}})
	if err != nil {
		t.Fatal(err)
	}
	signing, err := auth.NewJWT(auth.JWTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const base = "https://issuer.example.test"
	h, err := auth.New(auth.Options{BaseURL: base, Secret: strings.Repeat("d", 40), Plugins: []auth.Plugin{p, signing}, Store: s, RateLimit: new(bool)})
	if err != nil {
		t.Fatal(err)
	}
	// A usable document sends the signed-out browser to the login page; an
	// unusable one never does.
	reachesLogin := func(client string) bool {
		q := url.Values{"client_id": {client}, "response_type": {"code"}, "redirect_uri": {"http://127.0.0.1:41234/cb"}, "scope": {"openid"}, "state": {"s"},
			"code_challenge": {strings.Repeat("c", 43)}, "code_challenge_method": {"S256"}}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, httptest.NewRequest("GET", base+"/api/auth/oauth2/authorize?"+q.Encode(), nil))
		return strings.Contains(out.Header().Get("Location"), "/login")
	}
	if !reachesLogin("https://fine.example.test/client.json") {
		t.Fatal("a usable document did not reach the login page")
	}
	for _, client := range []string{big, page, moved} {
		if reachesLogin(client) {
			t.Fatal("an unusable document was accepted:", client)
		}
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: priv}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
	if err != nil {
		t.Fatal(err)
	}
	for i, client := range []string{"https://small.example.test/client.json", streamed, declared} {
		claims, _ := json.Marshal(map[string]any{"iss": client, "sub": client, "aud": base + "/api/auth", "exp": time.Now().Unix() + 60, "jti": "limit-" + strconv.Itoa(i)})
		signed, _ := signer.Sign(claims)
		assertion, _ := signed.CompactSerialize()
		form := url.Values{"client_assertion": {assertion}, "client_assertion_type": {op.ClientAssertionType}, "token": {"unknown"}}
		req := httptest.NewRequest("POST", base+"/api/auth/oauth2/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		if small := i == 0; (out.Code == 200) != small {
			t.Fatal("the key set of", client, "answered", out.Code, out.Body.String())
		}
	}
}

func newEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
