package organization

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"time"

	authn "github.com/Plain-Org/plain-auth"
)

// CreateOrganizationRequest creates an organization from trusted server code.
// The application authorizes the call. UserID names the creator, who becomes
// the first member with the creator role. No session selects the result.
type CreateOrganizationRequest struct {
	UserID   string
	Name     string
	Slug     string
	Logo     *string
	Metadata map[string]any
	// AdditionalFields sets declared organization fields by name, including
	// those clients cannot write. A missing field takes its default.
	AdditionalFields map[string]any
}

// CreatedOrganization is a new organization with its creator's membership.
type CreatedOrganization struct {
	Organization
	Members []Member `json:"members"`
}

// BeforeOrganizationCreation describes a proposed organization and its creator.
type BeforeOrganizationCreation struct {
	Organization Organization
	User         authn.User
}

// AfterOrganizationCreation describes a committed organization.
type AfterOrganizationCreation struct {
	Organization Organization
	User         authn.User
	Member       Member
}

// OrganizationCreatorStore reads the account named by a trusted creation.
type OrganizationCreatorStore interface {
	OrganizationCreator(ctx context.Context, userID string) (authn.User, error)
}

// CreateOrganization creates an organization owned by request.UserID. It
// applies the organization limits and creation hooks but not
// AllowUserToCreateOrganization, which governs signed-in users.
func (s *Service) CreateOrganization(ctx context.Context, request CreateOrganizationRequest) (*CreatedOrganization, error) {
	o := s.options
	if request.UserID == "" {
		return nil, validation("userId")
	}
	if request.Name == "" {
		return nil, validation("name")
	}
	if request.Slug == "" {
		return nil, validation("slug")
	}
	group, err := newOrganization(request.Name, request.Slug, request.Logo, request.Metadata)
	if err != nil {
		return nil, err
	}
	if group.AdditionalFields, err = o.newRowValues(OrganizationModel, request.AdditionalFields, true); err != nil {
		return nil, err
	}
	user := authn.User{ID: request.UserID}
	if lookup, ok := o.Store.(OrganizationCreatorStore); ok {
		if user, err = lookup.OrganizationCreator(ctx, request.UserID); err != nil {
			return nil, err
		}
	} else if o.BeforeCreateOrganization != nil || o.AfterCreateOrganization != nil || o.OrganizationLimitReached != nil {
		return nil, errors.New("organization: trusted creation with callbacks requires an OrganizationCreatorStore")
	}
	if err = o.checkOrganizationLimit(ctx, user); err != nil {
		return nil, err
	}
	created, err := o.createOrganization(ctx, user, group, nil, nil, true)
	return filled(ctx, o.filler, created, err)
}

func newOrganization(name, slug string, logo *string, metadata map[string]any) (Organization, error) {
	group := Organization{ID: rand.Text(), Name: name, Slug: slug, Logo: logo, CreatedAt: time.Now().UTC().Truncate(time.Millisecond)}
	if metadata != nil {
		raw, err := json.Marshal(metadata)
		if err != nil {
			return Organization{}, validation("metadata")
		}
		group.Metadata = raw
	}
	return group, nil
}

// createOrganization runs the creation hooks around one store write: every
// before hook first, then the organization, membership, default team and
// selection together, then the after hooks. Another runtime writes between
// its hooks, so a failing member or team hook there leaves a partial
// organization (safety). A nil session marks a trusted creation that
// selects nothing.
func (o Options) createOrganization(ctx context.Context, user authn.User, group Organization, session *authn.SessionResult, r *http.Request, keep bool) (*CreatedOrganization, error) {
	sessionID := ""
	if session != nil {
		sessionID = session.Session.ID
	}
	if before := o.BeforeCreateOrganization; before != nil {
		proposed := group
		proposed.Metadata = bytes.Clone(group.Metadata)
		creator, err := detachedUser(user)
		if err != nil {
			return nil, err
		}
		override, err := before(ctx, BeforeOrganizationCreation{Organization: proposed, User: creator})
		if err != nil {
			return nil, err
		}
		if override != nil {
			if group, err = o.applyCreationOverride(group, *override); err != nil {
				return nil, err
			}
		}
	}
	member := Member{ID: rand.Text(), OrganizationID: group.ID, UserID: user.ID, Role: o.rolePolicy.CreatorRole(), CreatedAt: group.CreatedAt}
	var err error
	if member.AdditionalFields, err = o.newFieldValues(MemberModel, nil); err != nil {
		return nil, err
	}
	if err := o.beforeAddMember(ctx, &member, user, group); err != nil {
		return nil, err
	}
	if o.teamStore != nil && o.Teams != nil && !o.Teams.DisableDefaultTeam {
		values, err := o.newFieldValues(TeamModel, nil)
		if err != nil {
			return nil, err
		}
		ctx = WithModelFieldValues(ctx, TeamModel, values)
	}
	var defaultTeam *Team
	if o.defaultTeamHooks() {
		team, err := o.beforeDefaultTeam(ctx, user, group, session, r)
		if err != nil {
			return nil, err
		}
		defaultTeam = &team
		if err = o.Store.(DefaultTeamStore).CreateOrganizationWithTeam(ctx, group, member, sessionID, keep, defaultTeam); err != nil {
			return nil, err
		}
	} else if err := o.Store.CreateOrganization(ctx, group, member, sessionID, keep); err != nil {
		return nil, err
	}
	if err := o.afterAddMember(ctx, member, user, group); err != nil {
		return nil, err
	}
	if after := o.AfterCreateTeam; after != nil && defaultTeam != nil {
		in, err := detachedTeamChange(TeamChange{Team: *defaultTeam, User: &user, Organization: group})
		if err != nil {
			return nil, err
		}
		if err = after(ctx, in); err != nil {
			return nil, err
		}
	}
	if after := o.AfterCreateOrganization; after != nil {
		committed := group
		committed.Metadata = bytes.Clone(group.Metadata)
		creator, err := detachedUser(user)
		if err != nil {
			return nil, err
		}
		if err = after(ctx, AfterOrganizationCreation{Organization: committed, User: creator, Member: member}); err != nil {
			return nil, err
		}
	}
	return &CreatedOrganization{Organization: group, Members: []Member{member}}, nil
}

func (o Options) applyCreationOverride(group Organization, override ProfileUpdate) (Organization, error) {
	change, err := override.Snapshot()
	if err != nil {
		return group, err
	}
	if change.AdditionalFields != nil {
		values, err := o.fieldValues(OrganizationModel, change.AdditionalFields, "", true, true)
		if err != nil {
			return group, err
		}
		group.AdditionalFields = maps.Clone(group.AdditionalFields)
		if group.AdditionalFields == nil {
			group.AdditionalFields = make(map[string]any, len(values))
		}
		maps.Copy(group.AdditionalFields, values)
	}
	if change.Name != nil {
		group.Name = *change.Name
	}
	if change.Slug != nil {
		group.Slug = *change.Slug
	}
	if change.ClearLogo {
		group.Logo = nil
	} else if change.Logo != nil {
		logo := *change.Logo
		group.Logo = &logo
	}
	if change.Metadata != nil {
		if group.Metadata, err = json.Marshal(change.Metadata); err != nil {
			return group, validation("metadata")
		}
	}
	return group, nil
}

// beforeDefaultTeam proposes the default team, named after the organization,
// to BeforeCreateTeam and then to Teams.CreateDefaultTeam, each of which may
// rename it.
func (o Options) beforeDefaultTeam(ctx context.Context, user authn.User, group Organization, session *authn.SessionResult, r *http.Request) (Team, error) {
	team := Team{Name: group.Name, OrganizationID: group.ID, AdditionalFields: ModelFieldValues(ctx, TeamModel)}
	if before := o.BeforeCreateTeam; before != nil {
		in, err := detachedTeamChange(TeamChange{Team: team, User: &user, Organization: group})
		if err != nil {
			return team, err
		}
		override, err := before(ctx, in)
		if err != nil {
			return team, err
		}
		if override != nil && override.Name != nil {
			team.Name = *override.Name
		}
	}
	if create := o.Teams.CreateDefaultTeam; create != nil {
		creator, err := detachedUser(user)
		if err != nil {
			return team, err
		}
		proposed := group
		proposed.Metadata = bytes.Clone(group.Metadata)
		override, err := create(ctx, DefaultTeamInput{Organization: proposed, User: creator, Team: team, Session: session, Request: r})
		if err != nil {
			return team, err
		}
		if override != nil && override.Name != nil {
			team.Name = *override.Name
		}
	}
	return team, nil
}
