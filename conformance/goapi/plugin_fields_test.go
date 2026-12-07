package goapi_test

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/memory"
)

// birthdayPlugin declares a required user field, a server-only and a hidden
// one, and a session field, as a plugin's schema does in another runtime.
func birthdayPlugin() authn.Plugin {
	return authn.Plugin{ID: "birthday",
		UserAdditionalFields: map[string]authn.UserField{
			"birthday": {Type: authn.FieldString, Required: true},
			"cohort":   {Type: authn.FieldString, ServerOnly: true, Default: "2026"},
			"secret":   {Type: authn.FieldString, Hidden: true},
		},
		SessionAdditionalFields: map[string]authn.SessionField{"device": {Type: authn.FieldString}},
	}
}

// A plugin's user and session fields behave like the host's: a required one
// must be sent at sign-up, a server-only one takes its default and cannot
// be set, a hidden one is never returned, the session field comes back with
// the session, and the HTTP description lists them. Neither the host's nor
// the plugin's maps change.
func TestPluginDeclaredFields(t *testing.T) {
	plugin := birthdayPlugin()
	before := maps.Clone(plugin.UserAdditionalFields)
	host := map[string]authn.UserField{"plan": {Type: authn.FieldString}}
	opts := authn.Options{Store: memory.New(), BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32), EmailAndPassword: true, RateLimit: new(bool),
		UserAdditionalFields: host, Plugins: []authn.Plugin{plugin}}
	fields, err := opts.UserFields()
	if err != nil || !slices.Equal(slices.Sorted(maps.Keys(fields)), []string{"birthday", "cohort", "plan", "secret"}) {
		t.Fatal("UserFields returned", fields, err)
	}
	a, err := authn.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(host) != 1 || !maps.EqualFunc(before, plugin.UserAdditionalFields, func(x, y authn.UserField) bool { return x.Type == y.Type && x.Required == y.Required }) || len(plugin.UserAdditionalFields) != 3 {
		t.Fatal("New changed the declarations")
	}
	h := http.Header{"Origin": {"https://auth.example"}, "Content-Type": {"application/json"}}
	read := func(res *http.Response) map[string]any {
		data, _ := io.ReadAll(res.Body)
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		return out
	}
	if out := read(serve(t, a, "POST", "/api/auth/sign-up/email", `{"name":"Sam","email":"sam@example.test","password":"local fixture password"}`, h, 400)); out["code"] != "MISSING_FIELD" {
		t.Fatal("a sign-up without the plugin's required field answered", out)
	}
	// A server-only field sent at sign-up keeps its default.
	res := serve(t, a, "POST", "/api/auth/sign-up/email", `{"name":"Sam","email":"sam@example.test","password":"local fixture password","birthday":"1990-01-02","cohort":"2000","secret":"x"}`, h, 200)
	user, _ := read(res)["user"].(map[string]any)
	if user["birthday"] != "1990-01-02" || user["cohort"] != "2026" {
		t.Fatal("the sign-up returned", user)
	}
	if _, shown := user["secret"]; shown {
		t.Fatal("a hidden plugin field was returned")
	}
	signed := http.Header{}
	for _, c := range res.Cookies() {
		signed.Add("Cookie", c.Name+"="+c.Value)
	}
	signed.Set("Origin", "https://auth.example")
	signed.Set("Content-Type", "application/json")
	if out := read(serve(t, a, "POST", "/api/auth/update-user", `{"cohort":"2000"}`, signed, 400)); out["code"] != "FIELD_NOT_ALLOWED" {
		t.Fatal("updating a server-only plugin field answered", out)
	}
	session := read(serve(t, a, "GET", "/api/auth/get-session", "", signed, 200))
	if u, _ := session["user"].(map[string]any); u == nil || u["birthday"] != "1990-01-02" || u["secret"] != nil {
		t.Fatal("get-session returned the user", u)
	}
	if s, _ := session["session"].(map[string]any); s == nil || !slices.Contains(slices.Collect(maps.Keys(s)), "device") {
		t.Fatal("get-session did not include the plugin's session field:", session)
	}
	d := a.DescribeHTTP()
	if _, ok := d.UserFields["birthday"]; !ok || !slices.Contains(d.RequiredUserInputs, "birthday") {
		t.Fatal("the HTTP description lists", d.UserFields, d.RequiredUserInputs)
	}
}

// New and UserFields refuse the same clashes: a name the host or another
// plugin declares, a plugin name matching the host's column, a reserved
// name, a plugin's stored user field and a case-only difference.
func TestPluginFieldClashes(t *testing.T) {
	plugin := func(id string, fields map[string]authn.UserField) authn.Plugin {
		return authn.Plugin{ID: id, UserAdditionalFields: fields}
	}
	str := authn.UserField{Type: authn.FieldString}
	for name, opts := range map[string]authn.Options{
		"host and plugin":      {UserAdditionalFields: map[string]authn.UserField{"birthday": str}, Plugins: []authn.Plugin{plugin("a", map[string]authn.UserField{"birthday": str})}},
		"two plugins":          {Plugins: []authn.Plugin{plugin("a", map[string]authn.UserField{"birthday": str}), plugin("b", map[string]authn.UserField{"birthday": str})}},
		"host column":          {UserAdditionalFields: map[string]authn.UserField{"born": {Type: authn.FieldString, Column: "birthday"}}, Plugins: []authn.Plugin{plugin("a", map[string]authn.UserField{"birthday": str})}},
		"reserved name":        {Plugins: []authn.Plugin{plugin("a", map[string]authn.UserField{"email": str})}},
		"stored user field":    {Plugins: []authn.Plugin{plugin("a", map[string]authn.UserField{"birthday": str}), {ID: "b", StoredUserFields: map[string]authn.UserField{"birthday": str}}}},
		"case-only difference": {UserAdditionalFields: map[string]authn.UserField{"Birthday": str}, Plugins: []authn.Plugin{plugin("a", map[string]authn.UserField{"birthday": str})}},
	} {
		opts.Store, opts.BaseURL, opts.Secret, opts.EmailAndPassword = memory.New(), "https://auth.example", strings.Repeat("s", 32), true
		_, helperErr := opts.UserFields()
		_, newErr := authn.New(opts)
		if helperErr == nil || newErr == nil {
			t.Errorf("%s: UserFields answered %v and New %v", name, helperErr, newErr)
		}
	}
	session := authn.Options{Store: memory.New(), BaseURL: "https://auth.example", Secret: strings.Repeat("s", 32),
		SessionAdditionalFields: map[string]authn.SessionField{"device": {Type: authn.FieldString}},
		Plugins:                 []authn.Plugin{{ID: "a", SessionAdditionalFields: map[string]authn.SessionField{"device": {Type: authn.FieldString}}}}}
	if _, err := session.SessionFields(); err == nil || !strings.Contains(err.Error(), `plugin "a" declares session field "device"`) {
		t.Fatal("a session field clash answered", err)
	}
	if _, err := authn.New(session); err == nil {
		t.Fatal("New accepted a session field clash")
	}
}
