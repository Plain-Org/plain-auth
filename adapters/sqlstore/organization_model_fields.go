package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Plain-Org/plain-auth/internal/sessionfields"
	org "github.com/Plain-Org/plain-auth/plugins/organization"
)

var (
	_ org.ModelFieldStoreProvider = (*Store)(nil)
	_ org.ModelFieldReader        = (*Store)(nil)
)

// WithOrganizationModelFields validates the declared organization, member,
// invitation and team columns without changing the shared pool, and returns
// a view that writes them with each new row.
func (s *Store) WithOrganizationModelFields(f org.ModelFields) (org.Store, error) {
	normalized := make(map[string]map[string]sessionfields.Field, 4)
	for _, entry := range []struct {
		model     string
		defs      map[string]org.ModelField
		normalize func(map[string]sessionfields.Field) (map[string]sessionfields.Field, error)
	}{
		{org.OrganizationModel, f.Organization, sessionfields.NormalizeOrganization},
		{org.MemberModel, f.Member, sessionfields.NormalizeMember},
		{org.InvitationModel, f.Invitation, sessionfields.NormalizeInvitation},
		{org.TeamModel, f.Team, sessionfields.NormalizeTeam},
	} {
		model := entry.model
		fields, err := entry.normalize(entry.defs)
		if err != nil {
			return nil, err
		}
		if err := s.validateModelFields(model, fields); err != nil {
			return nil, err
		}
		if len(fields) > 0 {
			normalized[model] = fields
		}
	}
	view := *s
	view.orgModelFields = normalized
	return &view, nil
}

// orgFieldInsert returns the declared columns of a model's new row and
// their values: the parsed value, or else the field's static default.
func (s *Store) orgFieldInsert(model string, values map[string]any) (columns string, args []any, err error) {
	fields := s.orgModelFields[model]
	for _, name := range sessionfields.Names(fields) {
		f := fields[name]
		value, present := values[name]
		// The plugin runs computed defaults before the transaction. A row
		// another caller creates takes the static default.
		if !present {
			if value, err = f.Value(f.StaticDefault()); err != nil {
				return "", nil, fmt.Errorf("sqlstore: %s field %q: %w", model, name, err)
			}
		}
		columns += `,"` + f.Column + `"`
		args = append(args, s.fieldParameter(value))
	}
	return columns, args, nil
}

// orgFieldUpdate returns the SET terms and values for the declared fields
// an update carries.
func (s *Store) orgFieldUpdate(model string, values map[string]any) (terms string, args []any) {
	fields := s.orgModelFields[model]
	for _, name := range sessionfields.Names(fields) {
		value, present := values[name]
		if !present {
			continue
		}
		terms += `,"` + fields[name].Column + `"=?`
		args = append(args, s.fieldParameter(value))
	}
	return terms, args
}

// OrganizationModelFieldValues reads the readable declared fields of the
// given rows, keyed by row ID. Rows that do not exist are left out.
func (s *Store) OrganizationModelFieldValues(ctx context.Context, model string, ids []string) (map[string]map[string]any, error) {
	return s.orgFieldValues(ctx, s.db, model, ids)
}

// orgFieldValue reads one row's readable declared fields in tx, so a row
// about to be deleted can still be returned with them.
func (s *Store) orgFieldValue(ctx context.Context, tx *sql.Tx, model, id string) (map[string]any, error) {
	values, err := s.orgFieldValues(ctx, tx, model, []string{id})
	return values[id], err
}

func (s *Store) orgFieldValues(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, model string, ids []string) (map[string]map[string]any, error) {
	switch model {
	case org.OrganizationModel, org.MemberModel, org.InvitationModel, org.TeamModel:
	default:
		return nil, errors.New("sqlstore: unknown organization model " + model)
	}
	fields := s.orgModelFields[model]
	var names []string
	cols := `"id"`
	for _, name := range sessionfields.Names(fields) {
		if !fields[name].Hidden {
			names = append(names, name)
			cols += `,"` + fields[name].Column + `"`
		}
	}
	// A model without readable fields still reports which rows exist, so a
	// stored record is told apart from one not saved yet.
	if len(ids) == 0 {
		return nil, nil
	}
	out := make(map[string]map[string]any, len(ids))
	const batch = 500
	for start := 0; start < len(ids); start += batch {
		chunk := ids[min(start, len(ids)):min(start+batch, len(ids))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		params := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		rows, err := db.QueryContext(ctx, s.bind(`SELECT `+cols+` FROM "`+model+`" WHERE "id" IN (`+params+`)`), args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			dest := []any{&id}
			for _, name := range names {
				dest = append(dest, scalarDestination(fields[name].Type))
			}
			if err := rows.Scan(dest...); err != nil {
				rows.Close()
				return nil, err
			}
			values := make(map[string]any, len(names))
			for i, name := range names {
				raw := scannedScalar(dest[i+1])
				if fields[name].JSONColumn() && raw != nil {
					raw = json.RawMessage(raw.(string))
				}
				value, err := fields[name].PublicValue(raw)
				if err != nil {
					rows.Close()
					return nil, err
				}
				values[name] = value
			}
			out[id] = values
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}
