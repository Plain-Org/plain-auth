package openapi_test

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/adapters/sqlstore"
	"github.com/Plain-Org/plain-auth/plugins/openapi"
	"github.com/Plain-Org/plain-auth/plugins/organization"
	"github.com/Plain-Org/plain-auth/schema"
)

// The description lists organization, member, invitation and team fields on
// their models and on the routes that accept them.
func TestOrganizationModelFieldDescription(t *testing.T) {
	fields := organization.ModelFields{
		Organization: map[string]organization.ModelField{
			"tier":   {Type: auth.FieldString, Required: true, Default: "free", Column: "org_tier"},
			"seats":  {Type: auth.FieldNumber, ServerOnly: true},
			"secret": {Type: auth.FieldString, Hidden: true},
		},
		Member:     map[string]organization.ModelField{"title": {Type: auth.FieldString}},
		Invitation: map[string]organization.ModelField{"labels": {Type: organization.RoleStringArray}},
		Team:       map[string]organization.ModelField{"color": {Type: auth.FieldString}, "rank": {Type: auth.FieldNumber, Required: true}},
	}
	store, err := sqlstore.OpenWithAdditionalFields(t.Context(), "sqlite", filepath.Join(t.TempDir(), "groups.db"), []string{"organization-teams"},
		schema.AdditionalFields{Organization: fields.Organization, Member: fields.Member, Invitation: fields.Invitation, Team: fields.Team})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	groups, err := organization.New(organization.Options{Store: store, Teams: &organization.TeamOptions{}, AdditionalFields: fields})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := openapi.New(openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	host, err := auth.New(auth.Options{Store: store, BaseURL: "https://groups.example", Secret: strings.Repeat("d", 40), Plugins: []auth.Plugin{groups, spec}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	host.ServeHTTP(w, httptest.NewRequest("GET", "/api/auth/open-api/generate-schema", nil))
	var doc obj
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || w.Code != 200 {
		t.Fatal(w.Code, err)
	}
	models := node(doc, "components", "schemas")
	org := node(models, "Organization", "properties")
	if node(org, "tier")["type"] != "string" || node(org, "seats")["readOnly"] != true || org["secret"] != nil || org["org_tier"] != nil ||
		!slices.Contains(node(models, "Organization")["required"].([]any), any("tier")) {
		t.Fatal("wrong organization output fields", node(models, "Organization"))
	}
	if !optionalString(node(models, "Member", "properties", "title")) || !optionalString(node(models, "Team", "properties", "color")) ||
		node(models, "Invitation", "properties", "labels", "items")["type"] != "string" {
		t.Fatal("missing member, team or invitation fields", models)
	}
	body := func(path string) obj {
		return node(doc, "paths", "/organization/"+path, "post", "requestBody", "content", "application/json", "schema")
	}
	create := body("create")
	if node(create, "properties", "tier")["type"] != "string" || node(create, "properties", "secret") == nil || node(create, "properties")["seats"] != nil ||
		!slices.Contains(create["required"].([]any), any("tier")) {
		t.Fatal("wrong create body fields", create)
	}
	update := node(body("update"), "properties", "data")
	if node(update, "properties", "tier")["type"] != "string" || node(update, "properties")["seats"] != nil || update["required"] != nil {
		t.Fatal("wrong update body fields", update)
	}
	if node(body("invite-member"), "properties", "labels", "items")["type"] != "string" ||
		!optionalString(node(body("create-team"), "properties", "color")) ||
		!optionalString(node(body("update-team"), "properties", "data", "properties", "color")) {
		t.Fatal("missing invitation or team body fields")
	}
	// A required team field is listed once.
	required := body("create-team")["required"].([]any)
	listed := 0
	for _, name := range required {
		if name == "rank" {
			listed++
		}
	}
	if listed != 1 {
		t.Fatal("the create-team body does not list its required field once", required)
	}
}

// optionalString reports a nullable string schema.
func optionalString(schema obj) bool {
	types, _ := schema["type"].([]any)
	return slices.Equal(types, []any{"string", "null"})
}
