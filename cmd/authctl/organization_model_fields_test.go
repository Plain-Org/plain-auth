package main

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Organization, member, invitation and team field files shape the generated
// schema, and a later field is added by migrate after check reports it.
func TestOrganizationModelFieldCommands(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			dir := t.TempDir()
			dsn, driver := filepath.Join(dir, "groups.sqlite"), "sqlite3"
			if dialect != "sqlite" {
				dsn = fieldCommandTarget(t, dialect)
				driver = map[string]string{"postgres": "pgx", "mysql": "mysql"}[dialect]
			}
			t.Setenv("AUTH_DSN", dsn)
			files := map[string]string{}
			for _, model := range []string{"organization", "member", "invitation", "team"} {
				files[model] = filepath.Join(dir, model+"-fields.json")
			}
			call := func(verb string) (string, error) {
				return fieldCommand(t, verb, "--dialect", dialect, "--plugins", "organization-teams",
					"--organization-fields", files["organization"], "--member-fields", files["member"],
					"--invitation-fields", files["invitation"], "--team-fields", files["team"])
			}
			writeFieldConfig(t, files["organization"], `{"tier":{"type":"string","column":"org_tier","required":true,"default":"free"}}`)
			writeFieldConfig(t, files["member"], `{"title":{"type":"string","column":"member_title"}}`)
			writeFieldConfig(t, files["invitation"], `{"labels":{"type":"string[]","column":"invite_labels"}}`)
			writeFieldConfig(t, files["team"], `{"color":{"type":"string","column":"team_color"}}`)
			ddl, err := call("generate")
			if err != nil {
				t.Fatal(err)
			}
			for _, column := range []string{"org_tier", "member_title", "invite_labels", "team_color"} {
				if strings.Count(ddl, column) != 1 {
					t.Fatalf("%s appears %d times in the generated schema", column, strings.Count(ddl, column))
				}
			}
			if _, err := call("migrate"); err != nil {
				t.Fatal(err)
			}
			if out, err := call("check"); err != nil {
				t.Fatal("a fresh schema failed its check", out, err)
			}
			db, err := sql.Open(driver, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			quote := func(q string) string {
				if dialect == "mysql" {
					return strings.ReplaceAll(q, `"`, "`")
				}
				return q
			}
			for _, q := range []string{
				`INSERT INTO "organization" ("id","name","slug","createdAt","org_tier") VALUES ('org','Studio','studio',CURRENT_TIMESTAMP,'pro')`,
				`INSERT INTO "team" ("id","name","organizationId","memberCount","createdAt","team_color") VALUES ('team','Ops','org',0,CURRENT_TIMESTAMP,'red')`,
			} {
				if _, err := db.ExecContext(t.Context(), quote(q)); err != nil {
					t.Fatal(err)
				}
			}
			writeFieldConfig(t, files["team"], `{"color":{"type":"string","column":"team_color"},"rank":{"type":"number","column":"team_rank"}}`)
			if out, err := call("check"); !errors.Is(err, errSchemaMismatch) || !strings.Contains(out, "team_rank") {
				t.Fatal("a missing team field was not reported", out, err)
			}
			if _, err := call("migrate"); err != nil {
				t.Fatal(err)
			}
			if out, err := call("check"); err != nil {
				t.Fatal("the added field failed its check", out, err)
			}
			var color string
			if err := db.QueryRowContext(t.Context(), quote(`SELECT "team_color" FROM "team" WHERE "team_rank" IS NULL`)).Scan(&color); err != nil || color != "red" {
				t.Fatal("migrate lost a team row", color, err)
			}
		})
	}
}
