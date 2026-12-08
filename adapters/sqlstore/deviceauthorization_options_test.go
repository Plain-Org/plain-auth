package sqlstore

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/deviceauthorization"
	"github.com/Plain-Org/plain-auth/schema"
)

// New refuses code lengths outside 1 to 191, a lifetime or interval under a
// second, and a verification URI with user information, a scheme other
// than HTTP(S) or a host without a scheme.
func TestDeviceAuthorizationOptionBounds(t *testing.T) {
	for name, o := range map[string]deviceauthorization.Options{
		"device code 192":       {DeviceCodeLength: 192},
		"device code -1":        {DeviceCodeLength: -1},
		"user code 192":         {UserCodeLength: 192},
		"user code -1":          {UserCodeLength: -1},
		"lifetime under 1s":     {ExpiresIn: 500 * time.Millisecond},
		"interval under 1s":     {Interval: 500 * time.Millisecond},
		"ftp verification URI":  {VerificationURI: "ftp://tv.example/x"},
		"verification userinfo": {VerificationURI: "https://user@tv.example/"},
		"host without a scheme": {VerificationURI: "//tv.example/x"},
	} {
		if _, err := deviceauthorization.New(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := deviceauthorization.New(deviceauthorization.Options{DeviceCodeLength: 191, UserCodeLength: 191}); err != nil {
		t.Fatal("191-character codes were refused:", err)
	}
	// A database without the device grant table is refused at startup.
	ddl, err := schema.Generate("sqlite", nil)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenWithSchema(t.Context(), "sqlite", organizationTestDSN(t, "sqlite"), ddl)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p, err := deviceauthorization.New(deviceauthorization.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authn.New(authn.Options{BaseURL: "https://device-schema.example", Secret: strings.Repeat("o", 32), Plugins: []authn.Plugin{p}, Store: store}); err == nil || !strings.Contains(err.Error(), "deviceCode") {
		t.Fatal("a database without the device grant table was accepted:", err)
	}
}

// A relative verification URI without a leading slash resolves beside the
// handler's path, and one with a leading slash on the origin.
func TestDeviceAuthorizationRelativeVerificationURI(t *testing.T) {
	ddl, err := schema.Generate("sqlite", []string{"device-authorization"})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://device-relative.example"
	for uri, want := range map[string]string{"activate?from=tv": origin + "/api/activate?from=tv", "/activate": origin + "/activate"} {
		store, err := OpenWithSchema(t.Context(), "sqlite", organizationTestDSN(t, "sqlite"), ddl)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		p, err := deviceauthorization.New(deviceauthorization.Options{VerificationURI: uri})
		if err != nil {
			t.Fatal(err)
		}
		a, err := authn.New(authn.Options{BaseURL: origin, Secret: strings.Repeat("o", 32), Plugins: []authn.Plugin{p}, Store: store, RateLimit: new(bool)})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", origin+"/api/auth/device/code", strings.NewReader("client_id=tv"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		var issued map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &issued)
		user, _ := issued["user_code"].(string)
		complete, _ := url.Parse(want)
		query := complete.Query()
		query.Set("user_code", user)
		complete.RawQuery = query.Encode()
		if w.Code != 200 || issued["verification_uri"] != want || issued["verification_uri_complete"] != complete.String() {
			t.Fatalf("%s resolved to %d %v", uri, w.Code, issued)
		}
	}
}

// A configured lifetime, interval, device code length and absolute
// verification URI reach the code response, the stored grant and polling;
// GET /device is limited to five lookups per lifetime.
func TestDeviceAuthorizationConfiguredOptions(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			dsn := organizationTestDSN(t, dialect)
			ddl, err := schema.Generate(dialect, []string{"device-authorization"})
			if err != nil {
				t.Fatal(err)
			}
			const origin = "https://device-options.example"
			var store *Store
			open := func(o deviceauthorization.Options, limit bool) *authn.Auth {
				t.Helper()
				s, err := OpenWithSchema(ctx, dialect, dsn, ddl)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { s.Close() })
				store = s
				o.ValidateClient = func(_ context.Context, c string) (bool, error) { return c == "tv", nil }
				p, err := deviceauthorization.New(o)
				if err != nil {
					t.Fatal(err)
				}
				a, err := authn.New(authn.Options{BaseURL: origin, Secret: strings.Repeat("o", 32), EmailAndPassword: true, Plugins: []authn.Plugin{p}, Store: s, RateLimit: &limit})
				if err != nil {
					t.Fatal(err)
				}
				return a
			}
			type response struct {
				status int
				data   map[string]any
				header http.Header
			}
			send := func(a *authn.Auth, method, path, body string, c *http.Cookie) response {
				r := httptest.NewRequest(method, origin+"/api/auth"+path, strings.NewReader(body))
				if body != "" {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					if strings.HasPrefix(body, "{") {
						r.Header.Set("Content-Type", "application/json")
					}
				}
				r.Header.Set("Origin", origin)
				if c != nil {
					r.AddCookie(c)
				}
				w := httptest.NewRecorder()
				a.ServeHTTP(w, r)
				var data map[string]any
				_ = json.Unmarshal(w.Body.Bytes(), &data)
				return response{w.Code, data, w.Header()}
			}
			poll := func(a *authn.Auth, device string) response {
				return send(a, "POST", "/device/token", url.Values{"grant_type": {authn.DeviceGrantType}, "device_code": {device}, "client_id": {"tv"}}.Encode(), nil)
			}
			setPolled := func(device string, ago time.Duration) {
				t.Helper()
				if _, err := store.db.ExecContext(ctx, store.bind(`UPDATE "deviceCode" SET "lastPolledAt"=? WHERE "deviceCode"=?`), store.date(time.Now().Add(-ago)), device); err != nil {
					t.Fatal(err)
				}
			}
			wantError := func(r response, code string) {
				t.Helper()
				if r.status != 400 || r.data["error"] != code {
					t.Fatalf("got %d %v, want %s", r.status, r.data, code)
				}
			}

			a := open(deviceauthorization.Options{ExpiresIn: 10 * time.Minute, Interval: 12 * time.Second, DeviceCodeLength: 191, VerificationURI: "https://tv.example/link"}, false)
			issued := send(a, "POST", "/device/code", "client_id=tv&scope=read", nil)
			device, _ := issued.data["device_code"].(string)
			user, _ := issued.data["user_code"].(string)
			if issued.status != 200 || issued.data["expires_in"] != float64(600) || issued.data["interval"] != float64(12) ||
				!regexp.MustCompile(`^[A-Za-z0-9]{191}$`).MatchString(device) || issued.data["verification_uri"] != "https://tv.example/link" ||
				issued.data["verification_uri_complete"] != "https://tv.example/link?user_code="+url.QueryEscape(user) {
				t.Fatalf("the code response did not follow the options: %d %v", issued.status, issued.data)
			}
			var expires time.Time
			if err := store.db.QueryRowContext(ctx, store.bind(`SELECT "expiresAt" FROM "deviceCode" WHERE "deviceCode"=?`), device).Scan(&expires); err != nil {
				t.Fatal(err)
			}
			if d := time.Until(expires); d < 9*time.Minute+50*time.Second || d > 10*time.Minute+5*time.Second {
				t.Fatal("the stored grant expires in", d)
			}
			wantError(poll(a, device), "authorization_pending")
			setPolled(device, 6*time.Second)
			wantError(poll(a, device), "slow_down")
			setPolled(device, 13*time.Second)
			wantError(poll(a, device), "authorization_pending")
			// The owner approves, and the 191-character code redeems.
			signedUp, err := a.SignUpEmail(ctx, authn.SignUpInput{Name: "Owner", Email: "owner@device.example", Password: "a local password"}, authn.RequestMeta{})
			if err != nil {
				t.Fatal(err)
			}
			owner := a.SessionCookie(signedUp.Token, true)
			if r := send(a, "GET", "/device?user_code="+url.QueryEscape(user), "", owner); r.status != 200 {
				t.Fatal("the owner's lookup answered", r.status, r.data)
			}
			body, _ := json.Marshal(map[string]string{"userCode": user})
			if r := send(a, "POST", "/device/approve", string(body), owner); r.status != 200 {
				t.Fatal("approval answered", r.status, r.data)
			}
			setPolled(device, 13*time.Second)
			if r := poll(a, device); r.status != 200 || r.data["access_token"] == nil {
				t.Fatal("the approved code did not redeem", r.status, r.data)
			}
			// A code past its lifetime is expired.
			late := send(a, "POST", "/device/code", "client_id=tv", nil)
			lateDevice, _ := late.data["device_code"].(string)
			if _, err := store.db.ExecContext(ctx, store.bind(`UPDATE "deviceCode" SET "expiresAt"=? WHERE "deviceCode"=?`), store.date(time.Now().Add(-time.Second)), lateDevice); err != nil {
				t.Fatal(err)
			}
			wantError(poll(a, lateDevice), "expired_token")

			// The lookup limit's window is the lifetime.
			limited := open(deviceauthorization.Options{ExpiresIn: 10 * time.Minute}, true)
			for i := range 6 {
				r := send(limited, "GET", "/device?user_code=UNKNOWN"+strconv.Itoa(i), "", nil)
				if i < 5 {
					if r.status == 429 {
						t.Fatal("lookup", i+1, "was limited")
					}
					continue
				}
				retry, _ := strconv.Atoi(r.header.Get("X-Retry-After"))
				if r.status != 429 || retry < 595 || retry > 600 {
					t.Fatalf("the sixth lookup answered %d with X-Retry-After %q", r.status, r.header.Get("X-Retry-After"))
				}
			}
		})
	}
}

// Custom generators may return up to 191 characters, which issue and match
// exactly; a longer code or a generator error stores nothing.
func TestDeviceAuthorizationGeneratorLimits(t *testing.T) {
	ctx := t.Context()
	ddl, err := schema.Generate("sqlite", []string{"device-authorization"})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://device-generators.example"
	for name, tc := range map[string]struct {
		device, user string
		fail         error
		ok           bool
	}{
		"191-character device code": {device: strings.Repeat("é", 191), ok: true},
		"191-character user code":   {user: strings.Repeat("x", 191), ok: true},
		"192-character device code": {device: strings.Repeat("d", 192)},
		"192-character user code":   {user: strings.Repeat("x", 192)},
		"failing generator":         {fail: errors.New("the generator failed")},
	} {
		t.Run(name, func(t *testing.T) {
			store, err := OpenWithSchema(ctx, "sqlite", ":memory:", ddl)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			o := deviceauthorization.Options{}
			if tc.device != "" || tc.fail != nil {
				o.GenerateDeviceCode = func(context.Context) (string, error) { return tc.device, tc.fail }
			}
			if tc.user != "" {
				o.GenerateUserCode = func(context.Context) (string, error) { return tc.user, nil }
			}
			p, err := deviceauthorization.New(o)
			if err != nil {
				t.Fatal(err)
			}
			a, err := authn.New(authn.Options{BaseURL: origin, Secret: strings.Repeat("g", 32), Plugins: []authn.Plugin{p}, Store: store, RateLimit: new(bool)})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", origin+"/api/auth/device/code", strings.NewReader("client_id=tv"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			var data map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &data)
			var rows int
			if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM "deviceCode"`).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			if !tc.ok {
				if w.Code < 400 || rows != 0 {
					t.Fatalf("answered %d %v with %d rows stored", w.Code, data, rows)
				}
				if tc.fail == nil && (w.Code != 400 || data["error"] != "invalid_request" || data["error_description"] != "Generated code must contain 1 to 191 characters") {
					t.Fatalf("an over-long code answered %d %v", w.Code, data)
				}
				return
			}
			if w.Code != 200 || rows != 1 {
				t.Fatalf("answered %d %v with %d rows stored", w.Code, data, rows)
			}
			if tc.device != "" && data["device_code"] != tc.device || tc.user != "" && data["user_code"] != tc.user {
				t.Fatal("the custom code was not issued as generated", data)
			}
			lookup := httptest.NewRequest("GET", origin+"/api/auth/device?user_code="+url.QueryEscape(data["user_code"].(string)), nil)
			lw := httptest.NewRecorder()
			a.ServeHTTP(lw, lookup)
			if lw.Code != 200 {
				t.Fatal("the issued user code did not look up", lw.Code, lw.Body.String())
			}
		})
	}
}
