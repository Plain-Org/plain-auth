package organization

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/internal/sessionfields"
)

// ModelField declares a host-defined column on an organization, a member,
// an invitation or a team.
type ModelField = auth.SessionField

// ModelFields declares the additional columns of each organization model.
// The routes that create and update a model accept its writable fields, and
// every response and hook that carries the model returns its readable ones;
// a hook also receives the Hidden values of a record not saved yet.
//
// Unlike another runtime, member, team and invitation hook overrides cannot
// change these fields (simplicity), and a computed default runs before the
// store's transaction (safety). A row another plugin creates, such as an SSO
// membership, does not set them.
type ModelFields struct {
	Organization, Member, Invitation, Team map[string]ModelField
}

func (f ModelFields) empty() bool {
	return len(f.Organization) == 0 && len(f.Member) == 0 && len(f.Invitation) == 0 && len(f.Team) == 0
}

// normalize validates each model's declarations and returns owned copies.
func (f ModelFields) normalize() (ModelFields, error) {
	var err error
	if f.Organization, err = sessionfields.NormalizeOrganization(f.Organization); err != nil {
		return f, err
	}
	if f.Member, err = sessionfields.NormalizeMember(f.Member); err != nil {
		return f, err
	}
	if f.Invitation, err = sessionfields.NormalizeInvitation(f.Invitation); err != nil {
		return f, err
	}
	f.Team, err = sessionfields.NormalizeTeam(f.Team)
	return f, err
}

// The organization models, as ModelFieldReader and the store's tables name
// them.
const (
	OrganizationModel = "organization"
	MemberModel       = "member"
	InvitationModel   = "invitation"
	TeamModel         = "team"
)

// ModelFieldStoreProvider binds the declarations to a store view that
// writes them with each new row and reads them back.
type ModelFieldStoreProvider interface {
	WithOrganizationModelFields(ModelFields) (Store, error)
}

// ModelFieldReader reads the readable additional fields of stored rows,
// keyed by row ID.
type ModelFieldReader interface {
	OrganizationModelFieldValues(ctx context.Context, model string, ids []string) (map[string]map[string]any, error)
}

type modelFieldValuesKey struct{ model string }

// WithModelFieldValues carries a model's parsed additional field values to
// the store through the context: for a team's insert or update, and for the
// membership accept-invitation creates, which the store reads with
// ModelFieldValues(ctx, MemberModel). Other new organizations, members and
// invitations carry theirs on the model itself.
func WithModelFieldValues(ctx context.Context, model string, values map[string]any) context.Context {
	if len(values) == 0 {
		return ctx
	}
	return context.WithValue(ctx, modelFieldValuesKey{model}, values)
}

// ModelFieldValues returns the values WithModelFieldValues carries.
func ModelFieldValues(ctx context.Context, model string) map[string]any {
	values, _ := ctx.Value(modelFieldValuesKey{model}).(map[string]any)
	return values
}

// modelDefs returns one model's declarations.
func (o Options) modelDefs(model string) map[string]ModelField {
	switch model {
	case OrganizationModel:
		return o.AdditionalFields.Organization
	case MemberModel:
		return o.AdditionalFields.Member
	case InvitationModel:
		return o.AdditionalFields.Invitation
	case TeamModel:
		return o.AdditionalFields.Team
	}
	return nil
}

// fieldIssues reads a model's fields from a request body, at its top level
// or under data for an update, as another runtime's additional fields
// arrive. Fields declared without input are ignored, as that runtime strips
// them. Trusted server code may write every declared field.
func (o Options) fieldIssues(model string, input map[string]any, path string, patch, trusted bool) (map[string]any, []string) {
	defs := o.modelDefs(model)
	if len(defs) == 0 {
		return nil, nil
	}
	if trusted {
		// Server code may write every field, and a field it leaves out
		// takes its default.
		defs = maps.Clone(defs)
		for name, f := range defs {
			if _, present := input[name]; !present && f.Default != nil && !patch {
				delete(defs, name)
				continue
			}
			f.ServerOnly = false
			defs[name] = f
		}
	}
	return fieldInputIssues(defs, input, path, patch)
}

func (o Options) fieldValues(model string, input map[string]any, path string, patch, trusted bool) (map[string]any, error) {
	values, issues := o.fieldIssues(model, input, path, patch, trusted)
	if len(issues) != 0 {
		return nil, problem(400, "VALIDATION_ERROR", strings.Join(issues, "; "))
	}
	return values, nil
}

// newFieldValues completes a new row's values with each missing field's
// default. A computed default is host code, so it runs here, before the
// store's transaction.
func (o Options) newFieldValues(model string, values map[string]any) (map[string]any, error) {
	defs := o.modelDefs(model)
	if len(defs) == 0 {
		return values, nil
	}
	values = maps.Clone(values)
	if values == nil {
		values = make(map[string]any, len(defs))
	}
	for _, name := range sessionfields.Names(defs) {
		if _, present := values[name]; present {
			continue
		}
		value, err := defs[name].CreationDefault()
		if err != nil {
			return nil, fmt.Errorf("organization: default for %s field %q: %w", model, name, err)
		}
		values[name] = value
	}
	return values, nil
}

// newRowValues reads a new row's fields from input and completes them with
// defaults.
func (o Options) newRowValues(model string, input map[string]any, trusted bool) (map[string]any, error) {
	values, err := o.fieldValues(model, input, "", false, trusted)
	if err != nil {
		return nil, err
	}
	return o.newFieldValues(model, values)
}

// configureModelFields normalizes the declarations and binds them to the
// store.
func (o *Options) configureModelFields() error {
	if o.AdditionalFields.empty() {
		return nil
	}
	fields, err := o.AdditionalFields.normalize()
	if err != nil {
		return err
	}
	if len(fields.Team) > 0 && o.Teams == nil {
		return errors.New("organization: team fields require Teams")
	}
	provider, ok := o.Store.(ModelFieldStoreProvider)
	if !ok {
		return errors.New("organization: additional fields require a ModelFieldStoreProvider")
	}
	store, err := provider.WithOrganizationModelFields(fields)
	if err != nil {
		return err
	}
	reader, ok := store.(ModelFieldReader)
	if !ok {
		return errors.New("organization: additional fields require a ModelFieldReader")
	}
	// Every response goes through the filler, which also keeps Hidden
	// values out of responses when no field is readable.
	o.Store, o.AdditionalFields = store, fields
	o.filler = &fieldFiller{reader: reader, fields: fields}
	o.fillHooks(o.filler)
	return nil
}
