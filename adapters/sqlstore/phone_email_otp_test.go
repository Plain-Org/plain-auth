package sqlstore

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/emailotp"
	"github.com/Plain-Org/plain-auth/plugins/phonenumber"
)

// With the phone number plugin, a new account from /sign-in/email-otp
// refuses a phone number in the body: the code is spent and no user is
// created. An existing account signs in and keeps no number, and a falsy
// value counts as no number.
func TestEmailOTPSignUpRefusesPhoneNumber(t *testing.T) {
	for _, dialect := range []string{"memory", "sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			store, _ := phoneStores(t, dialect)
			codes := map[string]string{}
			otp, err := emailotp.New(emailotp.Options{Send: func(_ context.Context, m emailotp.Message) error {
				codes[m.Email] = m.OTP
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			phone, err := phonenumber.New(phonenumber.Options{SendOTP: func(context.Context, phonenumber.Message) error { return nil }})
			if err != nil {
				t.Fatal(err)
			}
			const origin = "https://phone-otp.auth.test"
			a, err := auth.New(auth.Options{Store: store, BaseURL: origin, Secret: strings.Repeat("p", 32), EmailAndPassword: true, PasswordHash: testPasswordHash, PasswordVerify: testPasswordVerify, RateLimit: new(bool), Plugins: []auth.Plugin{otp, phone}})
			if err != nil {
				t.Fatal(err)
			}
			call := func(path string, body map[string]any) (int, map[string]any) {
				t.Helper()
				raw, _ := json.Marshal(body)
				r := httptest.NewRequest("POST", origin+"/api/auth"+path, strings.NewReader(string(raw)))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", origin)
				w := httptest.NewRecorder()
				a.ServeHTTP(w, r)
				var out map[string]any
				_ = json.Unmarshal(w.Body.Bytes(), &out)
				return w.Code, out
			}
			send := func(email string) string {
				t.Helper()
				if code, out := call("/email-otp/send-verification-otp", map[string]any{"email": email, "type": "sign-in"}); code != 200 {
					t.Fatal("send failed", code, out)
				}
				return codes[email]
			}

			const fresh = "fresh@phone-otp.test"
			code := send(fresh)
			if status, out := call("/sign-in/email-otp", map[string]any{"email": fresh, "otp": code, "phoneNumber": "+12025550101"}); status != 400 || out["code"] != "PHONE_NUMBER_CANNOT_BE_SET" {
				t.Fatal("a new account accepted a phone number", status, out)
			}
			if status, out := call("/sign-in/email-otp", map[string]any{"email": fresh, "otp": code}); status != 400 || out["code"] != "INVALID_OTP" {
				t.Fatal("the refused sign-up left its code usable", status, out)
			}
			if status, out := call("/sign-up/email", map[string]any{"name": "Fresh", "email": fresh, "password": "phone-otp-password"}); status != 200 {
				t.Fatal("the refused sign-up created a user", status, out)
			}

			const owner = "owner@phone-otp.test"
			if status, out := call("/sign-up/email", map[string]any{"name": "Owner", "email": owner, "password": "phone-otp-password"}); status != 200 {
				t.Fatal("sign-up failed", status, out)
			}
			status, out := call("/sign-in/email-otp", map[string]any{"email": owner, "otp": send(owner), "phoneNumber": "+12025550102"})
			user, _ := out["user"].(map[string]any)
			if status != 200 || user == nil || user["phoneNumber"] != nil {
				t.Fatal("an existing account did not sign in without a number", status, out)
			}

			// A falsy number counts as none on both sign-up routes.
			for i, falsy := range []any{"", false, 0} {
				email := fmt.Sprintf("falsy%d@phone-otp.test", i)
				if status, out := call("/sign-in/email-otp", map[string]any{"email": email, "otp": send(email), "phoneNumber": falsy}); status != 200 {
					t.Fatalf("phone number %#v refused an email-code sign-up: %d %v", falsy, status, out)
				}
				if status, out := call("/sign-up/email", map[string]any{"name": "Falsy", "email": "signup-" + email, "password": "phone-otp-password", "phoneNumber": falsy}); status != 200 {
					t.Fatalf("phone number %#v refused an email sign-up: %d %v", falsy, status, out)
				}
			}
			if status, out := call("/sign-up/email", map[string]any{"name": "Truthy", "email": "truthy@phone-otp.test", "password": "phone-otp-password", "phoneNumber": 5}); status != 400 || out["code"] != "PHONE_NUMBER_CANNOT_BE_SET" {
				t.Fatal("a numeric phone number was accepted on sign-up", status, out)
			}
		})
	}
}
