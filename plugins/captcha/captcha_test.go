package captcha_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/memory"
	"github.com/Plain-Org/plain-auth/plugins/captcha"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func instance(t *testing.T, o captcha.Options, ip authn.ClientIPOptions) *authn.Auth {
	t.Helper()
	p, err := captcha.New(o)
	if err != nil {
		t.Fatal(err)
	}
	h, err := authn.New(authn.Options{
		Store: memory.New(), Secret: strings.Repeat("s", 32), BaseURL: "http://app.example.org/mount", Plugins: []authn.Plugin{p}, EmailAndPassword: true, ClientIP: ip,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func request(h *authn.Auth, method, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://app.example.org"+path, nil)
	r.Header.Set("X-Forwarded-For", "203.0.113.4")
	if token != "" {
		r.Header.Set("X-Captcha-Response", token)
	}
	r.RemoteAddr = "127.0.0.1:9210"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestProviderContracts(t *testing.T) {
	data, err := os.ReadFile("testdata/reference.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Name, Override    string
		Provider          captcha.Provider
		Missing, NoSecret bool
		MinScore          *float64
		Status            int
		Reply             json.RawMessage
		Sent              *struct {
			URL, Method, Type string
			Fields            map[string]string
		}
		Expected struct {
			Status        int
			Code, Message string
		}
	}
	if err = json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	overridden := map[captcha.Provider]bool{}
	for _, f := range fixtures {
		if f.Override != "" && f.Sent != nil && f.Sent.URL == f.Override {
			overridden[f.Provider] = true
		}
	}
	for _, p := range []captcha.Provider{captcha.GoogleRecaptcha, captcha.CloudflareTurnstile, captcha.HCaptcha, captcha.CaptchaFox} {
		if !overridden[p] {
			t.Fatalf("no fixture sends %s verification to an override address", p)
		}
	}
	for _, f := range fixtures {
		t.Run(f.Name, func(t *testing.T) {
			sent := false
			o := captcha.Options{Provider: f.Provider, SecretKey: "fixture-secret", SiteKey: "site-key", Endpoints: []string{"/ok"}, MinScore: f.MinScore, ExpectedAction: "login", AllowedHostnames: []string{"app.example.org"}, SiteVerifyURLOverride: f.Override}
			if f.NoSecret {
				o.SecretKey = ""
			}
			o.Transport = transport(func(req *http.Request) (*http.Response, error) {
				if f.Sent == nil {
					t.Fatal("unexpected remote request")
				}
				sent = true
				if req.URL.String() != f.Sent.URL || req.Method != f.Sent.Method || req.Header.Get("Content-Type") != f.Sent.Type {
					t.Fatalf("unexpected provider request %s %s %s", req.Method, req.URL, req.Header.Get("Content-Type"))
				}
				deadline, ok := req.Context().Deadline()
				if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 10*time.Second {
					t.Fatal("verification request missing ten-second deadline")
				}
				fields := map[string]string{}
				if f.Sent.Type == "application/json" {
					if e := json.NewDecoder(req.Body).Decode(&fields); e != nil {
						t.Fatal(e)
					}
				} else {
					if e := req.ParseForm(); e != nil {
						t.Fatal(e)
					}
					for k, v := range req.PostForm {
						if len(v) != 1 {
							t.Fatal("duplicate verification parameter")
						}
						fields[k] = v[0]
					}
				}
				if !reflect.DeepEqual(fields, f.Sent.Fields) {
					t.Fatalf("verification fields %#v, want %#v", fields, f.Sent.Fields)
				}
				status := f.Status
				if status == 0 {
					status = 200
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(f.Reply)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
			})
			h := instance(t, o, authn.ClientIPOptions{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
			tok := "fixture-token"
			if f.Missing {
				tok = ""
			}
			w := request(h, "GET", "/mount/ok", tok)
			if sent != (f.Sent != nil) || w.Code != f.Expected.Status {
				t.Fatalf("status=%d, provider called=%v: %s", w.Code, sent, w.Body)
			}
			if w.Code != 200 {
				var response struct{ Code, Message string }
				if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Code != f.Expected.Code || response.Message != f.Expected.Message {
					t.Fatalf("error body %s", w.Body)
				}
			}
		})
	}
}

func TestPathsAndNativeMethods(t *testing.T) {
	for _, tc := range []struct {
		path     string
		patterns []string
		want     int
	}{
		{"/mount/sign-up/email", nil, 400}, {"/mount/sign-in/email", nil, 400}, {"/mount/request-password-reset", nil, 400},
		{"/mount/sign-in/email/", nil, 400}, {"/mount/sign-in//email", nil, 400},
		{"/mount/sign-in/email-otp", nil, 404}, {"/mount/sign-in/email/deep", nil, 404}, {"/mounted/sign-in/email", nil, 404},
		{"/mount/sign-in/email", []string{"/sign-in/*"}, 400}, {"/mount/sign-in/level/nested", []string{"/sign-in/*"}, 404},
		{"/mount/sign-in/level/nested", []string{"/sign-in/**"}, 400},
		{"/mount/sign-in/social", []string{"/sign-in/*"}, 400},
		// A configured list replaces the defaults.
		{"/mount/sign-up/email", []string{"/sign-in/*"}, 0},
	} {
		for _, provider := range []captcha.Provider{captcha.GoogleRecaptcha, captcha.CloudflareTurnstile, captcha.HCaptcha, captcha.CaptchaFox} {
			t.Run(string(provider)+tc.path+strings.Join(tc.patterns, ","), func(t *testing.T) {
				h := instance(t, captcha.Options{Provider: provider, SecretKey: "key", Endpoints: tc.patterns}, authn.ClientIPOptions{})
				w := request(h, "POST", tc.path, "")
				var out struct{ Code string }
				_ = json.Unmarshal(w.Body.Bytes(), &out)
				// A guarded route answers the captcha's own code, which the
				// handler's body validation never gives.
				guarded := tc.want == 400
				if guarded && (w.Code != 400 || out.Code != "MISSING_RESPONSE") || !guarded && (out.Code == "MISSING_RESPONSE" || tc.want != 0 && w.Code != tc.want) {
					t.Fatalf("%d %s", w.Code, w.Body)
				}
			})
		}
	}
	h := instance(t, captcha.Options{Provider: captcha.HCaptcha, SecretKey: "key"}, authn.ClientIPOptions{})
	user, err := h.SignUpEmail(context.Background(), authn.SignUpInput{Name: "User", Email: "fixture@example.org", Password: "user-password"}, authn.RequestMeta{})
	if err != nil || user.User.Email != "fixture@example.org" {
		t.Fatalf("direct signup %v", err)
	}
}

func TestPeerPrivacyAndServiceErrors(t *testing.T) {
	for _, tc := range []struct {
		name, reply, wantIP string
		disable             bool
		want                int
	}{
		{"direct peer", `{"success":true}`, "127.0.0.1", false, 200},
		{"tracking disabled", `{"success":true}`, "", true, 200},
		{"malformed JSON", "invalid", "127.0.0.1", false, 500},
		{"redirect", "", "127.0.0.1", false, 500},
		{"response exceeds bound", strings.Repeat(" ", 65537), "127.0.0.1", false, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			h := instance(t, captcha.Options{Provider: captcha.HCaptcha, SecretKey: "secret", Endpoints: []string{"/ok"}, Transport: transport(func(r *http.Request) (*http.Response, error) {
				calls++
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				if r.PostForm.Get("remoteip") != tc.wantIP || r.PostForm.Has("remoteip") != (tc.wantIP != "") {
					t.Fatalf("unexpected IP information: %v", r.PostForm)
				}
				code := 200
				header := http.Header{}
				if tc.name == "redirect" {
					code = 307
					header.Set("Location", "https://other.example.org/secret")
				}
				return &http.Response{StatusCode: code, Header: header, Body: io.NopCloser(strings.NewReader(tc.reply))}, nil
			})}, authn.ClientIPOptions{DisableTracking: tc.disable})
			w := request(h, "GET", "/mount/ok", "fixture-token")
			if w.Code != tc.want || calls != 1 {
				t.Fatalf("%d %s, calls %d", w.Code, w.Body, calls)
			}
		})
	}
}

func TestBotID(t *testing.T) {
	for _, tc := range []struct {
		name           string
		verdict        captcha.BotIDVerdict
		failed, custom bool
		want           int
	}{
		{"human", captcha.BotIDVerdict{}, false, false, 200},
		{"bot", captcha.BotIDVerdict{IsBot: true}, false, false, 403},
		{"allow verified bot", captcha.BotIDVerdict{IsBot: true, IsVerifiedBot: true, VerifiedBotName: "indexer", VerifiedBotCategory: "search"}, false, true, 200},
		{"custom deny human", captcha.BotIDVerdict{}, false, true, 403},
		{"provider failure", captcha.BotIDVerdict{}, true, false, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := captcha.Options{Provider: captcha.VercelBotID, Endpoints: []string{"/ok"}, CheckBotID: func(r *http.Request) (captcha.BotIDVerdict, error) {
				if _, ok := r.Context().Deadline(); !ok {
					t.Error("missing verdict deadline")
				}
				if tc.failed {
					return captcha.BotIDVerdict{}, errors.New("private diagnostic")
				}
				return tc.verdict, nil
			}}
			if tc.custom {
				o.ValidateRequest = func(r *http.Request, v captcha.BotIDVerdict) (bool, error) {
					return v.IsVerifiedBot && v.VerifiedBotName == "indexer" && v.VerifiedBotCategory == "search" && r.URL.Path == "/mount/ok", nil
				}
			}
			h := instance(t, o, authn.ClientIPOptions{})
			w := request(h, "GET", "/mount/ok", "")
			if w.Code != tc.want || strings.Contains(w.Body.String(), "private diagnostic") {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
		})
	}
}
func TestBotIDReturnsWhenCallerCancels(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	h := instance(t, captcha.Options{Provider: captcha.VercelBotID, Endpoints: []string{"/ok"}, CheckBotID: func(*http.Request) (captcha.BotIDVerdict, error) { <-release; return captcha.BotIDVerdict{}, nil }}, authn.ClientIPOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, "GET", "http://app.example.org/mount/ok", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 500 {
		t.Fatalf("pending BotID: %d %s", w.Code, w.Body)
	}
}

func TestProviderVerificationCancellation(t *testing.T) {
	h := instance(t, captcha.Options{Provider: captcha.GoogleRecaptcha, SecretKey: "fixture-secret", Endpoints: []string{"/ok"}, Transport: transport(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}, authn.ClientIPOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://app.example.org/mount/ok", nil)
	r.Header.Set("X-Captcha-Response", "fixture-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 500 || !strings.Contains(w.Body.String(), "UNKNOWN_ERROR") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// New refuses a verification override that is not an absolute http or https
// address with a host, or that carries credentials or a fragment.
func TestOverrideAddressChecks(t *testing.T) {
	for _, address := range []string{"/relative", "ftp://verify.example.org", "https:///verify", "https://user:pass@verify.example.org/", "https://verify.example.org/#part"} {
		if _, err := captcha.New(captcha.Options{Provider: captcha.GoogleRecaptcha, SecretKey: "k", SiteVerifyURLOverride: address}); err == nil {
			t.Fatal("New accepted the verification address", address)
		}
	}
}

// With default endpoints, every provider guards email sign-up, sign-in and
// password reset before their handlers: a request without a response, or a
// bot's, is refused with the provider's code, and a verified one reaches
// the handler. New refuses an empty or unknown provider, and BotID without
// its check.
func TestDefaultRoutesForEveryProvider(t *testing.T) {
	for _, bad := range []captcha.Options{{}, {Provider: "unknown"}, {Provider: captcha.VercelBotID}} {
		if _, err := captcha.New(bad); err == nil {
			t.Fatalf("New accepted %+v", bad)
		}
	}
	verified := transport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(`{"success":true,"score":0.9,"action":"login","hostname":"app.example.org"}`))}, nil
	})
	score := 0.5
	post := func(h *authn.Auth, path, body string, header http.Header) (int, string) {
		r := httptest.NewRequest("POST", "http://app.example.org"+path, strings.NewReader(body))
		r.Header = header.Clone()
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://app.example.org")
		r.RemoteAddr = "127.0.0.1:9210"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out struct{ Code string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out.Code
	}
	for _, provider := range []captcha.Provider{captcha.GoogleRecaptcha, captcha.CloudflareTurnstile, captcha.HCaptcha, captcha.CaptchaFox, captcha.VercelBotID} {
		t.Run(string(provider), func(t *testing.T) {
			hosts := []string{"app.example.org"}
			o := captcha.Options{Provider: provider, SecretKey: "key", SiteKey: "site", MinScore: &score, AllowedHostnames: hosts, Transport: verified}
			if provider == captcha.GoogleRecaptcha || provider == captcha.CloudflareTurnstile {
				o.ExpectedAction = "login"
			}
			refused, passed := http.Header{}, http.Header{"X-Captcha-Response": {"token"}}
			wantStatus, wantCode := 400, "MISSING_RESPONSE"
			if provider == captcha.VercelBotID {
				o = captcha.Options{Provider: provider, CheckBotID: func(r *http.Request) (captcha.BotIDVerdict, error) {
					return captcha.BotIDVerdict{IsBot: r.Header.Get("X-Test-Bot") != ""}, nil
				}}
				refused, passed = http.Header{"X-Test-Bot": {"1"}}, http.Header{}
				wantStatus, wantCode = 403, "VERIFICATION_FAILED"
			}
			h := instance(t, o, authn.ClientIPOptions{})
			email := strings.ReplaceAll(string(provider), "-", "") + "@example.org"
			// A refused sign-up creates no account: a verified sign-in for
			// it finds none.
			if status, code := post(h, "/mount/sign-up/email", `{"name":"User","email":"`+email+`","password":"user-password-1"}`, refused); status != wantStatus || code != wantCode {
				t.Fatalf("an unverified sign-up answered %d %s", status, code)
			}
			if status, code := post(h, "/mount/sign-in/email", `{"email":"`+email+`","password":"user-password-1"}`, passed); status != 401 || code != "INVALID_EMAIL_OR_PASSWORD" {
				t.Fatalf("a refused sign-up left an account behind: %d %s", status, code)
			}
			// A verified request gets its handler's own answer: this instance
			// sends no reset mail, so the reset route refuses on its own terms.
			for _, route := range []struct {
				path, body string
				status     int
				code       string
			}{
				{"/mount/sign-up/email", `{"name":"User","email":"` + email + `","password":"user-password-1"}`, 200, ""},
				{"/mount/sign-in/email", `{"email":"` + email + `","password":"user-password-1"}`, 200, ""},
				{"/mount/request-password-reset", `{"email":"` + email + `"}`, 400, "RESET_PASSWORD_DISABLED"},
			} {
				if status, code := post(h, route.path, route.body, refused); status != wantStatus || code != wantCode {
					t.Errorf("%s without verification answered %d %s", route.path, status, code)
				}
				if status, code := post(h, route.path, route.body, passed); status != route.status || code != route.code {
					t.Errorf("%s with verification answered %d %s", route.path, status, code)
				}
			}
		})
	}
}
