package sqlstore

import (
	"net/http/httptest"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/schema"
)

// A plugin's user and session fields need their columns: New refuses a store
// without them, and reopening the populated database with the combined
// declarations from Options adds them, after which sign-up stores and
// returns the field and the schema check finds nothing missing.
func TestPluginFieldColumns(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			dsn := organizationTestDSN(t, dialect)
			host := map[string]auth.UserField{"plan": {Type: auth.FieldString}}
			// The store has the host's column but none of the plugin's.
			plain, err := OpenWithAdditionalFields(t.Context(), dialect, dsn, nil, schema.AdditionalFields{User: host})
			if err != nil {
				t.Fatal(err)
			}
			off := false
			opts := auth.Options{BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32), EmailAndPassword: true, RateLimit: &off,
				UserAdditionalFields: host,
				Plugins: []auth.Plugin{{ID: "birthday",
					UserAdditionalFields: map[string]auth.UserField{
						"birthday": {Type: auth.FieldString},
						"vip":      {Type: auth.FieldBoolean},
						"score":    {Type: auth.FieldNumber},
						"joined":   {Type: auth.FieldDate},
					},
					SessionAdditionalFields: map[string]auth.SessionField{"device": {Type: auth.FieldString}},
				}}}
			users, err := opts.UserFields()
			if err != nil {
				t.Fatal(err)
			}
			sessions, err := opts.SessionFields()
			if err != nil {
				t.Fatal(err)
			}
			opts.Store = plain
			if _, err := auth.New(opts); err == nil || !strings.Contains(err.Error(), "missing") || strings.Contains(err.Error(), `"plan"`) {
				t.Fatal("New accepted a store without the plugin's columns:", err)
			}
			plain.Close()
			fields := schema.AdditionalFields{User: users, Session: sessions}
			store, err := OpenWithAdditionalFields(t.Context(), dialect, dsn, nil, fields)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { store.Close() })
			opts.Store = store
			a, err := auth.New(opts)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", "https://auth.example/api/auth/sign-up/email", strings.NewReader(`{"name":"Sam","email":"sam@example.test","password":"local fixture password","birthday":"1990-01-02","vip":true,"score":42,"joined":"2020-03-04T05:06:07.000Z"}`))
			r.Header.Set("Origin", "https://auth.example")
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"birthday":"1990-01-02"`) || !strings.Contains(w.Body.String(), `"vip":true`) || !strings.Contains(w.Body.String(), `"score":42`) || !strings.Contains(w.Body.String(), `"joined":"2020-03-04T05:06:07.000Z"`) {
				t.Fatal("a sign-up with the plugin's field answered", w.Code, w.Body)
			}
			var stored string
			var vip bool
			var score int
			if err := store.db.QueryRowContext(t.Context(), store.bind(`SELECT "birthday", "vip", "score" FROM "user" WHERE "email"=?`), "sam@example.test").Scan(&stored, &vip, &score); err != nil || stored != "1990-01-02" || !vip || score != 42 {
				t.Fatalf("the stored fields are %q %v %d (%v)", stored, vip, score, err)
			}
			findings, err := CheckSchemaWithAdditionalFields(t.Context(), dialect, dsn, nil, fields)
			if err != nil || len(findings) != 0 {
				t.Fatalf("the schema check found %v (%v)", findings, err)
			}
		})
	}
}
