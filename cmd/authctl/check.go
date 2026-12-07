package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Plain-Org/plain-auth/adapters/sqlstore"
	"github.com/Plain-Org/plain-auth/schema"
)

var errSchemaMismatch = errors.New("the database does not match the selected schema")

func failureCode(args []string, err error) int {
	if len(args) > 0 && args[0] == "check" && !errors.Is(err, errSchemaMismatch) {
		return 2
	}
	return 1
}

func checkDatabase(ctx context.Context, dialect string, profiles []string, options schema.Options, asJSON bool, out io.Writer) error {
	dsn := os.Getenv("AUTH_DSN")
	if dsn == "" {
		if _, err := schema.TablesWithOptions(dialect, profiles, options); err != nil {
			return err
		}
		return errors.New("set AUTH_DSN to the target database")
	}
	findings, err := sqlstore.CheckSchemaWithOptions(ctx, dialect, dsn, profiles, options)
	if err != nil {
		return err
	}
	if asJSON {
		if err := json.NewEncoder(out).Encode(findings); err != nil {
			return err
		}
	} else if len(findings) == 0 {
		_, err = fmt.Fprintln(out, "Schema check passed.")
		return err
	} else {
		for _, f := range findings {
			name := f.Table
			if f.Column != "" {
				column := f.Column
				if strings.ContainsFunc(column, unicode.IsControl) {
					column = strconv.Quote(column)
				}
				name += "." + column
			}
			if _, err := fmt.Fprintln(out, f.Kind, name); err != nil {
				return err
			}
		}
	}
	if len(findings) > 0 {
		return errSchemaMismatch
	}
	return nil
}

// migrationPlan lists, one line per table, the tables and columns a
// migration adds to the database at dsn, as another runtime lists them
// before migrating. A SQLite file that does not exist yet gets every table.
// It reports false when the plan cannot be read; the migration then
// reports its own error.
func migrationPlan(ctx context.Context, dialect, dsn string, profiles []string, options schema.Options) ([]string, bool) {
	tables, err := schema.TablesWithOptions(dialect, profiles, options)
	if err != nil {
		return nil, false
	}
	var findings []sqlstore.SchemaFinding
	sqlite := dialect == "sqlite" || dialect == "sqlite3"
	if _, statErr := os.Stat(dsn); sqlite && errors.Is(statErr, os.ErrNotExist) {
		for _, t := range tables {
			findings = append(findings, sqlstore.SchemaFinding{Kind: "missing-table", Table: t.Name})
		}
	} else if findings, err = sqlstore.CheckSchemaWithOptions(ctx, dialect, dsn, profiles, options); err != nil {
		return nil, false
	}
	columns := map[string][]string{}
	var order []string
	add := func(table string, names ...string) {
		if _, seen := columns[table]; !seen {
			order = append(order, table)
		}
		columns[table] = append(columns[table], names...)
	}
	for _, f := range findings {
		switch f.Kind {
		case "missing-table":
			for _, t := range tables {
				if t.Name == f.Table {
					// A created table also gets the configured additional fields.
					extra, err := options.AdditionalFields.Columns(t.Name)
					if err != nil {
						return nil, false
					}
					add(t.Name, append(slices.Clone(t.Columns), extra...)...)
				}
			}
		case "missing-column":
			add(f.Table, f.Column)
		}
	}
	lines := make([]string, 0, len(order))
	for _, table := range order {
		names := make([]string, len(columns[table]))
		for i, name := range columns[table] {
			names[i] = printable(name)
		}
		lines = append(lines, fmt.Sprintf("%s fields on %s table.", strings.Join(names, ", "), printable(table)))
	}
	return lines, true
}

// printable quotes a name that holds a control character.
func printable(name string) string {
	if strings.ContainsFunc(name, unicode.IsControl) {
		return strconv.Quote(name)
	}
	return name
}
