package sqlstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	sdk "github.com/Plain-Org/plain-auth/client"
	op "github.com/Plain-Org/plain-auth/plugins/oauthprovider"
	"github.com/Plain-Org/plain-auth/schema"
)

func TestOAuthUserInfoClaims(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			s, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"oauth-provider", "jwt"}, schema.Options{})
			must(err)
			t.Cleanup(func() { s.Close() })
			write := func(q string, args ...any) {
				t.Helper()
				_, err := s.db.ExecContext(ctx, s.bind(q), args...)
				must(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			date := s.date(now)
			until := s.date(now.Add(time.Hour))
			write(`INSERT INTO "user" ("id","email","name","emailVerified","createdAt","updatedAt") VALUES ('user','a@example.test','Sol',?,?,?)`, false, date, date)
			write(`INSERT INTO "session" ("id","token","userId","createdAt","updatedAt","expiresAt") VALUES ('sid','cookie','user',?,?,?)`, date, date, until)
			write(`INSERT INTO "oauthClient" ("id","clientId","redirectUris") VALUES ('other','other',?)`, `[]`)
			write(`INSERT INTO "oauthClient" ("id","clientId","redirectUris","subjectType","metadata") VALUES ('row','app',?,'pairwise',?)`, `["https://reports.example.test/callback"]`, `{"theme":"blue"}`)
			sum := sha256.Sum256([]byte("grant"))
			write(`INSERT INTO "oauthAccessToken" ("id","token","clientId","userId","sessionId","scopes","requestedUserInfoClaims","createdAt","expiresAt") VALUES ('at',?,'app','user','sid',?,?,?,?)`, base64.RawURLEncoding.EncodeToString(sum[:]), `["openid","profile"]`, `["email_verified"]`, date, until)
			called := 0
			var suppress bool
			opts := op.Options{PairwiseSecret: strings.Repeat("p", 32), UserInfo: op.UserInfoOptions{
				Extensions: []op.UserInfoClaimsFunc{
					func(ctx context.Context, in op.UserInfoInput) (map[string]any, error) {
						if in.Client == nil || in.Client.ClientID != "app" || string(in.Client.Extensions["theme"]) != `"blue"` || in.User.ID != "user" || in.Token["sub"] != "user" || in.Token["azp"] != "app" || len(in.RequestedClaims) != 1 || in.RequestedClaims[0] != "email_verified" ||
							!slices.Equal(in.Scopes, []string{"openid", "profile"}) {
							return nil, errors.New("unexpected extension context")
						}
						called++
						return map[string]any{"sub": "other", "given_name": "unexpected", "family_name": "unexpected", "picture": "unexpected", "name": "unsafe", "first": "A", "extra": "present", "nilExtension": nil}, nil
					},
					func(context.Context, op.UserInfoInput) (map[string]any, error) {
						return map[string]any{"first": "B"}, nil
					},
				},
				CustomClaims: func(_ context.Context, in op.UserInfoInput) (map[string]any, error) {
					if suppress {
						return nil, errors.New("private callback error")
					}
					return map[string]any{"name": in.User.Name + "!", "sub": "wrong", "extra": "operator"}, nil
				},
			}}
			// A provider extension's UserInfo contributor gets the same input
			// and runs after the host's list, so the first value still wins.
			opts.Extensions = []op.Extension{{UserInfoClaims: func(_ context.Context, in op.UserInfoInput) (map[string]any, error) {
				if in.Client == nil || in.Client.ClientID != "app" || in.User.ID != "user" || in.Token["sub"] != "user" || in.Token["azp"] != "app" ||
					!slices.Equal(in.RequestedClaims, []string{"email_verified"}) || !slices.Equal(in.Scopes, []string{"openid", "profile"}) {
					return nil, errors.New("unexpected provider extension context")
				}
				return map[string]any{"from_extension": "yes", "first": "C"}, nil
			}}}
			var observed error
			host := func(options op.Options) *auth.Auth {
				t.Helper()
				plug, err := op.New(options)
				must(err)
				for _, ep := range plug.Endpoints {
					if ep.Path == "/oauth2/userinfo" && !json.Valid(ep.OpenAPI) {
						t.Fatal("invalid UserInfo OpenAPI")
					}
				}
				off := false
				server, err := auth.New(auth.Options{OnAPIError: func(_ auth.ErrorContext, err error) error { observed = err; return nil }, Store: s, BaseURL: "https://issuer.example.test", BasePath: "/identity", Secret: strings.Repeat("s", 40), RateLimit: &off, Plugins: []auth.Plugin{plug}})
				must(err)
				return server
			}
			enriched, plain := host(opts), host(op.Options{PairwiseSecret: opts.PairwiseSecret})
			get := func(handler http.Handler, status int, authz ...string) map[string]any {
				t.Helper()
				r := httptest.NewRequest("GET", "https://internal.test/identity/oauth2/userinfo", nil)
				w := httptest.NewRecorder()
				w.Header().Set("Access-Control-Expose-Headers", "X-Trace")
				for _, v := range authz {
					r.Header.Add("Authorization", v)
				}
				handler.ServeHTTP(w, r)
				if w.Code != status || strings.Contains(w.Body.String(), "private callback error") {
					t.Fatalf("got %d %s, want %d (handler: %v)", w.Code, w.Body.String(), status, observed)
				}
				if status == 401 && !strings.Contains(strings.Join(w.Header().Values("Access-Control-Expose-Headers"), ","), "X-Trace,WWW-Authenticate") {
					t.Fatal("challenge not exposed with existing headers", w.Header())
				}
				var result map[string]any
				must(json.Unmarshal(w.Body.Bytes(), &result))
				return result
			}
			const bearer = "Bearer grant"
			baseline := get(plain, 200, bearer)
			if len(baseline) != 3 || baseline["sub"] == nil || baseline["sub"] == "user" || baseline["name"] != "Sol" || baseline["email_verified"] != false {
				t.Fatal("unexpected individual claims", baseline)
			}
			reader, err := sdk.New("https://issuer.example.test/identity", &http.Client{Transport: guestTransport{plain}})
			must(err)
			claims, headers, err := reader.OAuthUserInfo(ctx, "grant", "")
			must(err)
			if string(claims["sub"]) != `"`+baseline["sub"].(string)+`"` || headers.Get("Cache-Control") != "no-store" {
				t.Fatal("unexpected SDK UserInfo", claims, headers)
			}
			_, headers, err = reader.OAuthUserInfo(ctx, "grant", "proof")
			var problem *auth.APIError
			if !errors.As(err, &problem) || problem.Code != "invalid_token" || !strings.HasPrefix(headers.Get("WWW-Authenticate"), "DPoP ") {
				t.Fatal("missing SDK challenge", err, headers)
			}
			// A POST answers the same, with the token in a Bearer header or an
			// access_token form field.
			for name, r := range map[string]*http.Request{
				"header": httptest.NewRequest("POST", "https://internal.test/identity/oauth2/userinfo", nil),
				"form":   httptest.NewRequest("POST", "https://internal.test/identity/oauth2/userinfo", strings.NewReader("access_token=grant")),
			} {
				if name == "header" {
					r.Header.Set("Authorization", bearer)
				} else {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				w := httptest.NewRecorder()
				plain.ServeHTTP(w, r)
				var posted map[string]any
				must(json.Unmarshal(w.Body.Bytes(), &posted))
				if w.Code != 200 || !reflect.DeepEqual(posted, baseline) {
					t.Fatal("a POST did not answer as a GET", name, w.Code, posted)
				}
			}
			// A requested claim UserInfo does not resolve is left out, and an
			// unset picture is omitted rather than null.
			write(`UPDATE "oauthAccessToken" SET "requestedUserInfoClaims"=? WHERE "id"='at'`, `["email_verified","locale"]`)
			requested := get(plain, 200, bearer)
			if _, ok := requested["locale"]; ok || requested["email_verified"] != false {
				t.Fatal("the requested claims were not limited to supported ones", requested)
			}
			if _, ok := requested["picture"]; ok {
				t.Fatal("an unset picture was returned", requested)
			}
			write(`UPDATE "oauthAccessToken" SET "requestedUserInfoClaims"=? WHERE "id"='at'`, `["email_verified"]`)
			// A DPoP-bound token's proof must name the endpoint at the
			// configured base URL, not the address the request reached or one
			// that forwarding headers describe.
			key := newDPoPKey(t)
			write(`UPDATE "oauthAccessToken" SET "confirmation"=? WHERE "id"='at'`, `{"jkt":"`+key.thumb+`"}`)
			bound := func(target string) (int, string, map[string]any) {
				t.Helper()
				hash := sha256.Sum256([]byte("grant"))
				claims, err := json.Marshal(map[string]any{"htm": "GET", "htu": target, "iat": time.Now().Unix(), "jti": rand.Text(), "ath": base64.RawURLEncoding.EncodeToString(hash[:])})
				must(err)
				signed, err := key.signer.Sign(claims)
				must(err)
				proof, err := signed.CompactSerialize()
				must(err)
				r := httptest.NewRequest("GET", "https://internal.test/identity/oauth2/userinfo", nil)
				r.Header.Set("Authorization", "DPoP grant")
				r.Header.Set("DPoP", proof)
				r.Header.Set("X-Forwarded-Host", "proxy.example.test")
				r.Header.Set("X-Forwarded-Proto", "http")
				w := httptest.NewRecorder()
				plain.ServeHTTP(w, r)
				var answer map[string]any
				must(json.Unmarshal(w.Body.Bytes(), &answer))
				return w.Code, w.Header().Get("WWW-Authenticate"), answer
			}
			if status, _, answer := bound("https://issuer.example.test/identity/oauth2/userinfo"); status != 200 || answer["sub"] != baseline["sub"] {
				t.Fatal("a proof for the configured endpoint was refused", status, answer)
			}
			for _, target := range []string{"https://internal.test/identity/oauth2/userinfo", "http://proxy.example.test/identity/oauth2/userinfo"} {
				if status, challenge, answer := bound(target); status != 401 || answer["error"] != "invalid_dpop_proof" || !strings.HasPrefix(challenge, "DPoP") {
					t.Fatal("a proof for another endpoint was accepted", target, status, challenge, answer)
				}
			}
			// A bound token without a proof is refused for the proof; an
			// expired one is refused as a token whatever the proof says.
			noProof := httptest.NewRecorder()
			unproved := httptest.NewRequest("GET", "https://internal.test/identity/oauth2/userinfo", nil)
			unproved.Header.Set("Authorization", "DPoP grant")
			plain.ServeHTTP(noProof, unproved)
			if !strings.Contains(noProof.Body.String(), `"invalid_dpop_proof"`) || noProof.Code != 401 || !strings.HasPrefix(noProof.Header().Get("WWW-Authenticate"), "DPoP") {
				t.Fatal("a bound token without a proof was not refused for the proof", noProof.Code, noProof.Body.String())
			}
			write(`UPDATE "oauthAccessToken" SET "expiresAt"=? WHERE "id"='at'`, s.date(now.Add(-time.Hour)))
			if status, _, answer := bound("https://issuer.example.test/identity/oauth2/userinfo"); status != 401 || answer["error"] != "invalid_token" {
				t.Fatal("an expired bound token was not refused as a token", status, answer)
			}
			write(`UPDATE "oauthAccessToken" SET "expiresAt"=? WHERE "id"='at'`, until)
			// The bound token sent with the Bearer scheme is an invalid token.
			if refused := get(plain, 401, bearer); refused["error"] != "invalid_token" {
				t.Fatal("a DPoP-bound token was accepted with the Bearer scheme", refused)
			}
			write(`UPDATE "oauthAccessToken" SET "confirmation"=NULL WHERE "id"='at'`)
			// A request without a token gets both schemes, with no error code.
			anonymous := httptest.NewRecorder()
			plain.ServeHTTP(anonymous, httptest.NewRequest("GET", "https://internal.test/identity/oauth2/userinfo", nil))
			metadata, err := op.GetAuthorizationServerConfig(plain)
			must(err)
			if challenge := anonymous.Header().Get("WWW-Authenticate"); anonymous.Code != 401 || len(metadata.DPoPSigningAlgorithms) == 0 ||
				challenge != `Bearer, DPoP algs="`+strings.Join(metadata.DPoPSigningAlgorithms, " ")+`"` {
				t.Fatal("a request without a token was not challenged with both schemes and the proof algorithms", anonymous.Code, challenge)
			}
			// A token whose session has ended is refused with a challenge.
			write(`UPDATE "session" SET "expiresAt"=? WHERE "id"='sid'`, s.date(now.Add(-time.Minute)))
			if ended := get(plain, 401, bearer); ended["error"] != "invalid_token" {
				t.Fatal("a token of an ended session was not refused as invalid", ended)
			}
			write(`UPDATE "session" SET "expiresAt"=? WHERE "id"='sid'`, until)
			result := get(enriched, 200, bearer)
			if len(result) != 7 || result["name"] != "Sol!" || result["first"] != "A" || result["extra"] != "operator" || result["sub"] != baseline["sub"] || result["email_verified"] != false || called != 1 ||
				result["from_extension"] != "yes" {
				t.Fatal("claim authority", result, called)
			}
			if v, ok := result["nilExtension"]; !ok || v != nil {
				t.Fatal("missing explicit null", result)
			}
			suppress = true
			get(enriched, 500, bearer)
			suppress = false
			write(`UPDATE "user" SET "name"='  Mary   Ann  Lee ', "image"='https://profile.test/a', "emailVerified"=? WHERE "id"='user'`, true)
			write(`UPDATE "oauthAccessToken" SET "scopes"=? WHERE "id"='at'`, `["openid","profile","email"]`)
			result = get(plain, 200, bearer)
			if len(result) != 7 || result["given_name"] != "Mary Ann" || result["family_name"] != "Lee" || result["picture"] != "https://profile.test/a" || result["email_verified"] != true || result["email"] != "a@example.test" {
				t.Fatal("profile and email", result)
			}
			write(`UPDATE "user" SET "name"='' WHERE "id"='user'`)
			result = get(plain, 200, bearer)
			if name, ok := result["name"]; !ok || name != "" {
				t.Fatal("lost empty name", result)
			}
			get(plain, 400, bearer, bearer)
			get(plain, 401)
			// A refused token gets the invalid_token Bearer challenge.
			bearerChallenge := func(what string) {
				t.Helper()
				w := httptest.NewRecorder()
				r := httptest.NewRequest("GET", "https://internal.test/identity/oauth2/userinfo", nil)
				r.Header.Set("Authorization", bearer)
				plain.ServeHTTP(w, r)
				if w.Code != 401 || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), `Bearer error="invalid_token"`) {
					t.Fatal("a refused token was not challenged as invalid", what, w.Code, w.Header().Get("WWW-Authenticate"))
				}
			}
			write(`UPDATE "oauthAccessToken" SET "revoked"=? WHERE "id"='at'`, date)
			get(plain, 401, bearer)
			bearerChallenge("revoked")
			write(`UPDATE "oauthAccessToken" SET "revoked"=NULL,"expiresAt"=? WHERE "id"='at'`, s.date(now.Add(-time.Hour)))
			get(plain, 401, bearer)
			bearerChallenge("expired")
			write(`UPDATE "oauthAccessToken" SET "expiresAt"=?,"scopes"=? WHERE "id"='at'`, until, `["profile"]`)
			if got := get(plain, 400, bearer); got["error"] != "invalid_scope" {
				t.Fatal(got)
			}
			write(`UPDATE "oauthAccessToken" SET "userId"=NULL,"sessionId"=NULL,"scopes"=? WHERE "id"='at'`, `["openid"]`)
			if got := get(plain, 400, bearer); got["error"] != "invalid_request" {
				t.Fatal(got)
			}
			// A signed access token answers only for its scopes, whatever
			// claims its authorization requested.
			signing, err := auth.NewJWT(auth.JWTOptions{})
			must(err)
			signedPlug, err := op.New(op.Options{PairwiseSecret: opts.PairwiseSecret})
			must(err)
			off := false
			signedHost, err := auth.New(auth.Options{Store: s, BaseURL: "https://issuer.example.test", BasePath: "/identity", Secret: strings.Repeat("s", 40), RateLimit: &off, Plugins: []auth.Plugin{signedPlug, signing}})
			must(err)
			jwt, err := signedHost.SignJWT(ctx, "user", auth.JWTSignOptions{Issuer: signedHost.OAuthIssuer(), Audience: []string{"https://issuer.example.test/identity/oauth2/userinfo"}, Type: "at+jwt",
				ExpiresAt: time.Now().Add(time.Hour), Claims: map[string]any{"azp": "app", "scope": "openid", "sid": "sid"}})
			must(err)
			if signedClaims := get(signedHost, 200, "Bearer "+jwt); len(signedClaims) != 1 || signedClaims["sub"] == nil || signedClaims["sub"] == "user" {
				t.Fatal("a signed access token got more than its scopes cover", signedClaims)
			}
			write(`UPDATE "oauthClient" SET "disabled"=? WHERE "clientId"='app'`, true)
			get(plain, 401, bearer)
			if called != 2 {
				t.Fatal("extension called without authorized grant", called)
			}
		})
	}
}
