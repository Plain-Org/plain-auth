package sqlstore

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	org "github.com/Plain-Org/plain-auth/plugins/organization"
	"github.com/Plain-Org/plain-auth/schema"
)

// organizationMessages is the organization error table's wording.
var organizationMessages = map[string]string{
	"YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION":                     "You are not allowed to create a new organization",
	"YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS":                 "You have reached the maximum number of organizations",
	"ORGANIZATION_ALREADY_EXISTS":                                          "Organization already exists",
	"ORGANIZATION_SLUG_ALREADY_TAKEN":                                      "Organization slug already taken",
	"ORGANIZATION_NOT_FOUND":                                               "Organization not found",
	"USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION":                             "User is not a member of the organization",
	"YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_ORGANIZATION":                      "You are not allowed to update this organization",
	"YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_ORGANIZATION":                      "You are not allowed to delete this organization",
	"NO_ACTIVE_ORGANIZATION":                                               "No active organization",
	"USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION":                        "User is already a member of this organization",
	"MEMBER_NOT_FOUND":                                                     "Member not found",
	"ROLE_NOT_FOUND":                                                       "Role not found",
	"TEAM_NOT_FOUND":                                                       "Team not found",
	"YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER":                  "You cannot leave the organization as the only owner",
	"YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER":                   "You cannot leave the organization without an owner",
	"YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_MEMBER":                            "You are not allowed to delete this member",
	"YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION":             "You are not allowed to invite users to this organization",
	"USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION":                         "User is already invited to this organization",
	"INVITATION_NOT_FOUND":                                                 "Invitation not found",
	"YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION":                          "You are not the recipient of the invitation",
	"EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION": "Email verification required before accepting or rejecting invitation",
	"EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION":                           "Email verification required to view or list invitations for the session email",
	"YOU_ARE_NOT_ALLOWED_TO_CANCEL_THIS_INVITATION":                        "You are not allowed to cancel this invitation",
	"YOU_ARE_NOT_ALLOWED_TO_LIST_INVITATIONS":                              "You are not allowed to list invitations for this organization",
	"INVITER_IS_NO_LONGER_A_MEMBER_OF_THE_ORGANIZATION":                    "Inviter is no longer a member of the organization",
	"YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE":                    "You are not allowed to invite a user with this role",
	"YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_TEAMS":                         "You have reached the maximum number of teams",
	"UNABLE_TO_REMOVE_LAST_TEAM":                                           "Unable to remove last team",
	"YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER":                            "You are not allowed to update this member",
	"ORGANIZATION_MEMBERSHIP_LIMIT_REACHED":                                "Organization membership limit reached",
	"YOU_ARE_NOT_ALLOWED_TO_CREATE_TEAMS_IN_THIS_ORGANIZATION":             "You are not allowed to create teams in this organization",
	"YOU_ARE_NOT_ALLOWED_TO_DELETE_TEAMS_IN_THIS_ORGANIZATION":             "You are not allowed to delete teams in this organization",
	"YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_TEAM":                              "You are not allowed to update this team",
	"YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_TEAM":                              "You are not allowed to delete this team",
	"INVITATION_LIMIT_REACHED":                                             "Invitation limit reached",
	"TEAM_MEMBER_LIMIT_REACHED":                                            "Team member limit reached",
	"USER_IS_NOT_A_MEMBER_OF_THE_TEAM":                                     "User is not a member of the team",
	"YOU_DO_NOT_HAVE_AN_ACTIVE_TEAM":                                       "You do not have an active team",
	"YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM_MEMBER":                      "You are not allowed to create a new member",
	"YOU_ARE_NOT_ALLOWED_TO_REMOVE_A_TEAM_MEMBER":                          "You are not allowed to remove a team member",
	"YOU_ARE_NOT_ALLOWED_TO_ACCESS_THIS_ORGANIZATION":                      "You are not allowed to access this organization as an owner",
	"YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION":                            "You are not a member of this organization",
	"MISSING_AC_INSTANCE":                                                  "Dynamic Access Control requires a pre-defined ac instance on the server auth plugin. Read server logs for more information",
	"YOU_MUST_BE_IN_AN_ORGANIZATION_TO_CREATE_A_ROLE":                      "You must be in an organization to create a role",
	"YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE":                                 "You are not allowed to create a role",
	"YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE":                                 "You are not allowed to update a role",
	"YOU_ARE_NOT_ALLOWED_TO_DELETE_A_ROLE":                                 "You are not allowed to delete a role",
	"YOU_ARE_NOT_ALLOWED_TO_READ_A_ROLE":                                   "You are not allowed to read a role",
	"YOU_ARE_NOT_ALLOWED_TO_LIST_A_ROLE":                                   "You are not allowed to list a role",
	"TOO_MANY_ROLES":                                                       "This organization has too many roles",
	"INVALID_RESOURCE":                                                     "The provided permission includes an invalid resource",
	"ROLE_NAME_IS_ALREADY_TAKEN":                                           "That role name is already taken",
	"CANNOT_DELETE_A_PRE_DEFINED_ROLE":                                     "Cannot delete a pre-defined role",
	"ROLE_IS_ASSIGNED_TO_MEMBERS":                                          "Cannot delete a role that is assigned to members. Please reassign the members to a different role first",
	"INVALID_TEAM_ID":                                                      "Team id contains a reserved character",
}

// Every organization error a request can reach answers with its error
// table status, code and message, over HTTP and the trusted Go calls. Five
// codes of the table are never thrown by either runtime:
// YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM, TEAM_ALREADY_EXISTS,
// FAILED_TO_RETRIEVE_INVITATION, YOU_CAN_NOT_ACCESS_THE_MEMBERS_OF_THIS_TEAM
// and YOU_ARE_NOT_ALLOWED_TO_GET_A_ROLE.
func TestOrganizationErrorCodesAcrossEngines(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			store, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"organization-teams", "organization-roles"}, schema.Options{})
			must(err)
			t.Cleanup(func() { store.Close() })
			reached := map[string]bool{}
			answerWith := func(err error, status int, code, message string) {
				t.Helper()
				var problem *auth.APIError
				if !errors.As(err, &problem) || problem.Status != status || problem.Code != code || problem.Message != message {
					t.Fatalf("want %d %s %q, got %#v", status, code, message, err)
				}
			}
			answer := func(err error, status int, code string) {
				t.Helper()
				answerWith(err, status, code, organizationMessages[code])
				reached[code] = true
			}
			now := time.Now().UTC().Truncate(time.Millisecond)
			account := func(id string, verified bool) auth.Session {
				t.Helper()
				user := auth.User{ID: id, Name: id, Email: id + "@example.test", EmailVerified: verified, CreatedAt: now, UpdatedAt: now}
				session := auth.StoredSession{Session: auth.Session{ID: id + "-s", Token: id + "-t", UserID: id, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
				must(store.CreateUser(ctx, user, "", &session))
				return session.Session
			}
			ada, ann, mo, out, ivy, vic, zed := account("ada", true), account("ann", true), account("mo", true), account("out", true), account("ivy", false), account("vic", true), account("zed", true)
			one := 1
			main, err := org.NewService(org.Options{Store: store, Teams: &org.TeamOptions{MaximumTeams: 2, MaximumMembersPerTeam: &one},
				DynamicAccessControl: true, RoleControl: org.DefaultRoleControl(), RoleLimit: &org.RoleLimit{Maximum: 1}})
			must(err)
			sdk := map[string]*client.Client{}
			as := func(s auth.Session) *client.Client {
				if c := sdk[s.UserID]; c != nil {
					return c
				}
				sdk[s.UserID] = organizationRoleClient(t, store, main, s)
				return sdk[s.UserID]
			}
			post := func(s auth.Session, route string, body map[string]any) error {
				return as(s).Do(ctx, "POST", "/organization/"+route, body, nil)
			}
			get := func(s auth.Session, route string, query url.Values) error {
				return as(s).Do(ctx, "GET", "/organization/"+route+"?"+query.Encode(), nil, nil)
			}
			var created struct{ ID string }
			must(as(ada).Do(ctx, "POST", "/organization/create", map[string]any{"name": "Acme", "slug": "acme"}, &created))
			acme := created.ID
			answer(post(ada, "create", map[string]any{"name": "Acme", "slug": "acme", "keepCurrentActiveOrganization": true}), 400, "ORGANIZATION_ALREADY_EXISTS")
			answer(post(ada, "check-slug", map[string]any{"slug": "acme"}), 400, "ORGANIZATION_SLUG_ALREADY_TAKEN")
			answer(post(ada, "delete", map[string]any{"organizationId": ""}), 400, "ORGANIZATION_NOT_FOUND")
			answer(post(out, "set-active", map[string]any{"organizationId": acme}), 403, "USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION")
			// Members.
			members := map[string]string{}
			for who, role := range map[auth.Session]string{ann: "admin", mo: "member"} {
				m, err := main.AddMember(ctx, org.AddMemberRequest{OrganizationID: acme, UserID: who.UserID, Roles: []string{role}})
				must(err)
				members[who.UserID] = m.ID
			}
			_, err = main.AddMember(ctx, org.AddMemberRequest{OrganizationID: acme, UserID: mo.UserID, Roles: []string{"member"}})
			answer(err, 400, "USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION")
			answer(post(mo, "update", map[string]any{"organizationId": acme, "data": map[string]any{"name": "Taken"}}), 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_ORGANIZATION")
			answer(post(mo, "delete", map[string]any{"organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_ORGANIZATION")
			answer(post(ada, "remove-member", map[string]any{"memberIdOrEmail": "missing", "organizationId": acme}), 400, "MEMBER_NOT_FOUND")
			// As in another runtime, a role change names the unknown roles.
			answerWith(post(ada, "update-member-role", map[string]any{"memberId": members[mo.UserID], "role": "ghost", "organizationId": acme}), 400, "ROLE_NOT_FOUND", "ROLE_NOT_FOUND: ghost")
			answer(post(ada, "leave", map[string]any{"organizationId": acme}), 400, "YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER")
			var self struct{ ID string }
			must(as(ada).Do(ctx, "GET", "/organization/get-active-member", nil, &self))
			answer(post(ada, "update-member-role", map[string]any{"memberId": self.ID, "role": "member", "organizationId": acme}), 400, "YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER")
			answer(post(mo, "remove-member", map[string]any{"memberIdOrEmail": members[ann.UserID], "organizationId": acme}), 401, "YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_MEMBER")
			answer(post(mo, "update-member-role", map[string]any{"memberId": members[ann.UserID], "role": "member", "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER")
			answer(get(out, "list-members", url.Values{"organizationId": {acme}}), 403, "YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION")
			// Invitations.
			answer(post(mo, "invite-member", map[string]any{"email": "zed@example.test", "role": "member", "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION")
			answer(post(ann, "invite-member", map[string]any{"email": "zed@example.test", "role": "owner", "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE")
			var invitation struct{ ID string }
			must(as(ada).Do(ctx, "POST", "/organization/invite-member", map[string]any{"email": "ivy@example.test", "role": "member", "organizationId": acme}, &invitation))
			answer(post(ada, "invite-member", map[string]any{"email": "ivy@example.test", "role": "member", "organizationId": acme}), 400, "USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION")
			answer(post(ada, "invite-member", map[string]any{"email": "vic@example.test", "role": "member", "organizationId": acme, "teamId": "a,b"}), 400, "INVALID_TEAM_ID")
			answer(post(vic, "accept-invitation", map[string]any{"invitationId": "missing"}), 400, "INVITATION_NOT_FOUND")
			answer(post(vic, "accept-invitation", map[string]any{"invitationId": invitation.ID}), 403, "YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION")
			answer(post(mo, "cancel-invitation", map[string]any{"invitationId": invitation.ID}), 403, "YOU_ARE_NOT_ALLOWED_TO_CANCEL_THIS_INVITATION")
			answer(get(mo, "list-invitations", url.Values{"organizationId": {acme}}), 403, "YOU_ARE_NOT_ALLOWED_TO_LIST_INVITATIONS")
			answer(get(ivy, "list-user-invitations", nil), 403, "EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION")
			// Teams.
			answer(post(out, "create-team", map[string]any{"name": "Nowhere"}), 400, "NO_ACTIVE_ORGANIZATION")
			var two struct{ ID string }
			must(as(ada).Do(ctx, "POST", "/organization/create-team", map[string]any{"name": "Two", "organizationId": acme}, &two))
			answer(post(ada, "create-team", map[string]any{"name": "Three", "organizationId": acme}), 400, "YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_TEAMS")
			answer(post(ada, "update-team", map[string]any{"teamId": "missing", "data": map[string]any{"name": "X"}}), 400, "TEAM_NOT_FOUND")
			must(post(mo, "set-active", map[string]any{"organizationId": acme}))
			answer(post(mo, "create-team", map[string]any{"name": "Mine", "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_CREATE_TEAMS_IN_THIS_ORGANIZATION")
			answer(post(mo, "update-team", map[string]any{"teamId": two.ID, "data": map[string]any{"name": "Mine"}}), 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_TEAM")
			answer(post(mo, "remove-team", map[string]any{"teamId": two.ID, "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_DELETE_TEAMS_IN_THIS_ORGANIZATION")
			var teams []struct{ ID, Name string }
			must(as(ada).Do(ctx, "GET", "/organization/list-teams?organizationId="+acme, nil, &teams))
			defaultTeam := ""
			for _, team := range teams {
				if team.Name == "Acme" {
					defaultTeam = team.ID
				}
			}
			// The creator's default team is their active team.
			answer(post(ada, "remove-team", map[string]any{"teamId": defaultTeam, "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_TEAM")
			must(post(ada, "add-team-member", map[string]any{"teamId": two.ID, "userId": mo.UserID}))
			answer(post(ada, "add-team-member", map[string]any{"teamId": two.ID, "userId": ann.UserID}), 403, "TEAM_MEMBER_LIMIT_REACHED")
			answer(post(ada, "remove-team-member", map[string]any{"teamId": two.ID, "userId": ann.UserID}), 400, "USER_IS_NOT_A_MEMBER_OF_THE_TEAM")
			must(post(ann, "set-active", map[string]any{"organizationId": acme}))
			answer(post(ann, "set-active-team", map[string]any{"teamId": two.ID}), 403, "USER_IS_NOT_A_MEMBER_OF_THE_TEAM")
			// Another runtime answers this listing with 400 (documented).
			answer(get(out, "list-team-members", url.Values{"teamId": {two.ID}}), 403, "USER_IS_NOT_A_MEMBER_OF_THE_TEAM")
			answer(post(mo, "add-team-member", map[string]any{"teamId": two.ID, "userId": ann.UserID}), 403, "YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM_MEMBER")
			answer(post(mo, "remove-team-member", map[string]any{"teamId": two.ID, "userId": mo.UserID}), 403, "YOU_ARE_NOT_ALLOWED_TO_REMOVE_A_TEAM_MEMBER")
			answer(get(ann, "list-team-members", nil), 400, "YOU_DO_NOT_HAVE_AN_ACTIVE_TEAM")
			answer(get(out, "list-teams", url.Values{"organizationId": {acme}}), 403, "YOU_ARE_NOT_ALLOWED_TO_ACCESS_THIS_ORGANIZATION")
			must(post(ada, "remove-team", map[string]any{"teamId": two.ID, "organizationId": acme}))
			answer(post(ann, "remove-team", map[string]any{"teamId": defaultTeam, "organizationId": acme}), 400, "UNABLE_TO_REMOVE_LAST_TEAM")
			// Roles.
			answer(post(out, "create-role", map[string]any{"role": "editor", "permission": map[string]any{"member": []string{"update"}}}), 400, "YOU_MUST_BE_IN_AN_ORGANIZATION_TO_CREATE_A_ROLE")
			answer(post(mo, "create-role", map[string]any{"role": "editor", "permission": map[string]any{"member": []string{"update"}}, "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE")
			answer(post(mo, "update-role", map[string]any{"roleName": "editor", "data": map[string]any{"permission": map[string]any{"member": []string{"update"}}}, "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE")
			answer(post(mo, "delete-role", map[string]any{"roleName": "editor", "organizationId": acme}), 403, "YOU_ARE_NOT_ALLOWED_TO_DELETE_A_ROLE")
			answer(get(ada, "get-role", url.Values{"roleName": {"ghost"}, "organizationId": {acme}}), 400, "ROLE_NOT_FOUND")
			answer(post(ada, "create-role", map[string]any{"role": "editor", "permission": map[string]any{"bogus": []string{"x"}}, "organizationId": acme}), 400, "INVALID_RESOURCE")
			answer(post(ada, "create-role", map[string]any{"role": "member", "permission": map[string]any{"member": []string{"update"}}, "organizationId": acme}), 400, "ROLE_NAME_IS_ALREADY_TAKEN")
			must(post(ada, "create-role", map[string]any{"role": "editor", "permission": map[string]any{"member": []string{"update"}}, "organizationId": acme}))
			answer(post(ada, "create-role", map[string]any{"role": "writer", "permission": map[string]any{"member": []string{"update"}}, "organizationId": acme}), 400, "TOO_MANY_ROLES")
			answer(post(ada, "delete-role", map[string]any{"roleName": "owner", "organizationId": acme}), 400, "CANNOT_DELETE_A_PRE_DEFINED_ROLE")
			must(post(ada, "update-member-role", map[string]any{"memberId": members[mo.UserID], "role": "editor", "organizationId": acme}))
			answer(post(ada, "delete-role", map[string]any{"roleName": "editor", "organizationId": acme}), 400, "ROLE_IS_ASSIGNED_TO_MEMBERS")
			// The custom role carries no role read grant.
			answer(get(mo, "get-role", url.Values{"roleName": {"editor"}, "organizationId": {acme}}), 403, "YOU_ARE_NOT_ALLOWED_TO_READ_A_ROLE")
			answer(get(mo, "list-roles", url.Values{"organizationId": {acme}}), 403, "YOU_ARE_NOT_ALLOWED_TO_LIST_A_ROLE")
			// An invitation whose inviter left cannot be read.
			var pending struct{ ID string }
			must(as(ann).Do(ctx, "POST", "/organization/invite-member", map[string]any{"email": "zed@example.test", "role": "member", "organizationId": acme}, &pending))
			must(post(ada, "remove-member", map[string]any{"memberIdOrEmail": members[ann.UserID], "organizationId": acme}))
			answer(get(zed, "get-invitation", url.Values{"id": {pending.ID}}), 400, "INVITER_IS_NO_LONGER_A_MEMBER_OF_THE_ORGANIZATION")
			// Options that refuse or limit.
			other := func(o org.Options) *org.Service {
				t.Helper()
				o.Store = store
				s, err := org.NewService(o)
				must(err)
				return s
			}
			refused := other(org.Options{AllowUserToCreateOrganization: func(context.Context, auth.User) (bool, error) { return false, nil }})
			answer(organizationRoleClient(t, store, refused, vic).Do(ctx, "POST", "/organization/create", map[string]any{"name": "Vic", "slug": "vic"}, nil), 403, "YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION")
			limited := other(org.Options{OrganizationLimit: 1})
			answer(organizationRoleClient(t, store, limited, ada).Do(ctx, "POST", "/organization/create", map[string]any{"name": "Second", "slug": "second"}, nil), 403, "YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS")
			full := other(org.Options{MembershipLimit: org.MembershipLimit{Maximum: 2}})
			_, err = full.AddMember(ctx, org.AddMemberRequest{OrganizationID: acme, UserID: vic.UserID, Roles: []string{"member"}})
			answer(err, 403, "ORGANIZATION_MEMBERSHIP_LIMIT_REACHED")
			capped := other(org.Options{InvitationLimit: &org.InvitationLimit{Maximum: 1}})
			answer(organizationRoleClient(t, store, capped, ada).Do(ctx, "POST", "/organization/invite-member", map[string]any{"email": "vic@example.test", "role": "member", "organizationId": acme}, nil), 403, "INVITATION_LIMIT_REACHED")
			verified := other(org.Options{RequireVerifiedEmail: true})
			answer(organizationRoleClient(t, store, verified, ivy).Do(ctx, "POST", "/organization/accept-invitation", map[string]any{"invitationId": invitation.ID}, nil), 403, "EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION")
			static := other(org.Options{DynamicAccessControl: true})
			answer(organizationRoleClient(t, store, static, ada).Do(ctx, "POST", "/organization/create-role", map[string]any{"role": "auditor", "permission": map[string]any{"member": []string{"update"}}, "organizationId": acme}, nil), 501, "MISSING_AC_INSTANCE")
			unreachable := map[string]bool{"YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM": true, "TEAM_ALREADY_EXISTS": true, "FAILED_TO_RETRIEVE_INVITATION": true,
				"YOU_CAN_NOT_ACCESS_THE_MEMBERS_OF_THIS_TEAM": true, "YOU_ARE_NOT_ALLOWED_TO_GET_A_ROLE": true}
			for code := range organizationMessages {
				if !reached[code] && !unreachable[code] {
					t.Error("no request reached", code)
				}
			}
		})
	}
}
