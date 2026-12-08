package organization

import (
	"context"
	"errors"
	"net/http"
	"strings"

	auth "github.com/Plain-Org/plain-auth"
)

// TeamLimitInput describes the destination and the signed-in user. A trusted
// Service.CreateTeam call has no session or HTTP request.
type TeamLimitInput struct {
	OrganizationID string
	Session        *auth.SessionResult
	Request        *http.Request `json:"-"`
}

// CreateTeamRequest identifies the organization that will own a new team.
type CreateTeamRequest struct {
	OrganizationID string
	Name           string
	// AdditionalFields sets declared team fields by name. Server code may
	// set every declared field; the route accepts the writable ones. A
	// missing field takes its default.
	AdditionalFields map[string]any
}

// TeamCreationStore supports both authenticated HTTP and trusted server creation.
// A nil actor is reserved for direct server calls with an explicit organization.
type TeamCreationStore interface {
	CreateOrganizationTeam(context.Context, *TeamActor, CreateTeamRequest, *http.Request) (*Team, error)
}

var ErrTeamLimitChanged = problem(409, "TEAM_POLICY_INPUT_CHANGED", "Team policy inputs changed. Retry the request.")

// CreateTeam creates a team from trusted server code. The caller supplies the destination.
func (s *Service) CreateTeam(ctx context.Context, input CreateTeamRequest) (*Team, error) {
	if _, ok := s.options.teamStore.(TeamCreationStore); !ok {
		return nil, errors.New("organization: trusted team creation requires a TeamCreationStore")
	}
	team, err := s.options.createTeam(ctx, nil, input, nil)
	return filled(ctx, s.options.filler, team, err)
}

func (o Options) teamCreationEndpoint() auth.Endpoint {
	return auth.Endpoint{Method: http.MethodPost, Path: "/organization/create-team", Handler: func(c auth.EndpointContext) (any, error) {
		var issues []string
		var input CreateTeamRequest
		value, present := c.Body["name"]
		var ok bool
		if input.Name, ok = value.(string); !ok {
			issues = append(issues, bodyTypeIssue("name", "string", value, present))
		}
		if value, present = c.Body["organizationId"]; present {
			if input.OrganizationID, ok = value.(string); !ok {
				issues = append(issues, bodyTypeIssue("organizationId", "string", value, true))
			}
		}
		fields, fieldIssues := o.fieldIssues(TeamModel, c.Body, "", false, false)
		issues = append(issues, fieldIssues...)
		if len(issues) > 0 {
			return nil, problem(400, "VALIDATION_ERROR", strings.Join(issues, "; "))
		}
		input.AdditionalFields = fields
		session, err := endpointSession(c, http.MethodPost, "create-team")
		if err != nil {
			return nil, err
		}
		actor := TeamActor{UserID: session.User.ID, SessionID: session.Session.ID}
		if _, ok := o.teamStore.(TeamCreationStore); ok {
			return o.createTeam(c.Request.Context(), &actor, input, c.Request)
		}
		values, err := o.newFieldValues(TeamModel, input.AdditionalFields)
		if err != nil {
			return nil, err
		}
		return o.teamStore.CreateTeam(WithModelFieldValues(c.Request.Context(), TeamModel, values), actor, input.OrganizationID, input.Name)
	}}
}
