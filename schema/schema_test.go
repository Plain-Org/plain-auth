package schema_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Plain-Org/plain-auth/schema"
)

func TestGeneratePluginSelection(t *testing.T) {
	profiles := []string{"two-factor", "organization-teams", "stripe-subscriptions"}
	original := slices.Clone(profiles)
	got, err := schema.Generate("sqlite", profiles)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(profiles, original) {
		t.Fatal("caller-owned selection was modified")
	}
	for _, item := range []string{`"activeTeamId" text`, `"stripeCustomerId" text`, `create table "twoFactor"`, `create table "subscription"`, `create index "teamMember_userId_idx"`} {
		if !strings.Contains(got, item) {
			t.Fatalf("missing %s", item)
		}
	}
	repeated, err := schema.Generate("sqlite3", append(slices.Clone(profiles), "two-factor"))
	if err != nil || repeated != got {
		t.Fatal("repeating a profile changed the DDL", err)
	}
	for _, invalid := range [][]string{{""}, {"unsupported"}, {"organization", "organization-teams"}, {"organization,two-factor"}} {
		if _, err := schema.Generate("sqlite", invalid); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
	if _, err := schema.Generate("unknown", nil); err == nil {
		t.Fatal("accepted unknown dialect")
	}
}

// Tables lists the core tables with their columns, and a profile adds its
// own tables and columns.
func TestTablesListing(t *testing.T) {
	find := func(tables []schema.Table, name string) []string {
		for _, table := range tables {
			if strings.Trim(table.Name, `"`+"`") == name {
				return table.Columns
			}
		}
		return nil
	}
	core, err := schema.Tables("sqlite", nil)
	if err != nil {
		t.Fatal(err)
	}
	for table, column := range map[string]string{"user": "email", "session": "token", "account": "providerId", "verification": "identifier"} {
		if columns := find(core, table); !slices.ContainsFunc(columns, func(c string) bool { return strings.Contains(c, column) }) {
			t.Errorf("the core %s table lacks %s: %v", table, column, columns)
		}
	}
	if find(core, "twoFactor") != nil {
		t.Fatal("the core schema listed the twoFactor table")
	}
	factor, err := schema.Tables("sqlite", []string{"two-factor"})
	if err != nil {
		t.Fatal(err)
	}
	if find(factor, "twoFactor") == nil || !slices.ContainsFunc(find(factor, "user"), func(c string) bool { return strings.Contains(c, "twoFactorEnabled") }) {
		t.Fatal("the two-factor profile did not add its table and user column")
	}
}
