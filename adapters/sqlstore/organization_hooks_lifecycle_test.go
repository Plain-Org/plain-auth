package sqlstore

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	org "github.com/Plain-Org/plain-auth/plugins/organization"
	"github.com/Plain-Org/plain-auth/schema"
)

// One service with all thirty organization hooks runs each of them, in
// order, through an organization's whole life: creation with its default
// team, a profile update, three invitation decisions, a trusted grant and a
// role change, a team's life, a member's removal and the deletion. Creation
// runs every before hook ahead of the single write and the after hooks once
// it commits.
func TestOrganizationHooksLifecycle(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			store, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"organization-teams"}, schema.Options{})
			must(err)
			t.Cleanup(func() { store.Close() })
			now := time.Now().UTC().Truncate(time.Millisecond)
			account := func(id string) auth.Session {
				t.Helper()
				user := auth.User{ID: id, Name: id, Email: strings.ToLower(id) + "@example.test", CreatedAt: now, UpdatedAt: now}
				session := auth.StoredSession{Session: auth.Session{ID: id + "-s", Token: id + "-t", UserID: id, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
				must(store.CreateUser(ctx, user, "", &session))
				return session.Session
			}
			ada, grace, max, ned, lin := account("Ada"), account("Grace"), account("Max"), account("Ned"), account("Lin")
			var mu sync.Mutex
			var events []string
			fired := map[string]int{}
			record := func(parts ...string) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, strings.Join(parts, ":"))
				fired[parts[0]]++
			}
			step := func(want ...string) {
				t.Helper()
				mu.Lock()
				got := strings.Join(events, ",")
				events = nil
				mu.Unlock()
				if expected := strings.Join(want, ","); got != expected {
					t.Fatalf("hooks ran as\n%s\nwant\n%s", got, expected)
				}
			}
			decision := func(name string) org.InvitationDecisionHook {
				return func(_ context.Context, in org.InvitationDecisionEvent) error {
					member := ""
					if in.Member != nil {
						member = in.Member.UserID
					}
					record(name, in.Invitation.Email, in.Organization.Slug, member)
					return nil
				}
			}
			team := func(name string) func(context.Context, org.TeamChange) error {
				return func(_ context.Context, in org.TeamChange) error {
					record(name, in.Team.Name, in.Organization.Slug, boolText(in.Team.ID != ""))
					return nil
				}
			}
			teamMember := func(name string) func(context.Context, org.TeamMembershipChange) error {
				return func(_ context.Context, in org.TeamMembershipChange) error {
					record(name, in.Member.UserID, in.Team.Name, in.User.Email)
					return nil
				}
			}
			removal := func(name string) func(context.Context, org.MemberRemoval) error {
				return func(_ context.Context, in org.MemberRemoval) error {
					record(name, in.Member.UserID, in.User.Email, in.Organization.Slug)
					return nil
				}
			}
			deletion := func(name string) func(context.Context, org.OrganizationDeletion) error {
				return func(_ context.Context, in org.OrganizationDeletion) error {
					record(name, in.Organization.Slug, in.User.ID)
					return nil
				}
			}
			service, err := org.NewService(org.Options{Store: store, Teams: &org.TeamOptions{},
				BeforeCreateOrganization: func(_ context.Context, in org.BeforeOrganizationCreation) (*org.ProfileUpdate, error) {
					record("BeforeCreateOrganization", in.Organization.Slug, in.User.ID)
					return nil, nil
				},
				AfterCreateOrganization: func(_ context.Context, in org.AfterOrganizationCreation) error {
					record("AfterCreateOrganization", in.Organization.Slug, in.Member.UserID, in.Member.Role)
					return nil
				},
				BeforeAddMember: func(_ context.Context, in org.BeforeMemberAddition) (*org.MemberOverride, error) {
					record("BeforeAddMember", in.Member.UserID, in.Member.Role, in.Organization.Slug)
					return nil, nil
				},
				AfterAddMember: func(_ context.Context, in org.AfterMemberAddition) error {
					record("AfterAddMember", in.Member.UserID, in.Member.Role, boolText(in.Member.ID != ""))
					return nil
				},
				BeforeRemoveMember: removal("BeforeRemoveMember"), AfterRemoveMember: removal("AfterRemoveMember"),
				BeforeUpdateMemberRole: func(_ context.Context, in org.BeforeMemberRoleUpdate) (*org.MemberOverride, error) {
					record("BeforeUpdateMemberRole", in.Member.UserID, in.Member.Role, in.NewRole)
					return nil, nil
				},
				AfterUpdateMemberRole: func(_ context.Context, in org.AfterMemberRoleUpdate) error {
					record("AfterUpdateMemberRole", in.Member.UserID, in.Member.Role, in.PreviousRole)
					return nil
				},
				BeforeCreateTeam: func(ctx context.Context, in org.TeamChange) (*org.TeamOverride, error) {
					return nil, team("BeforeCreateTeam")(ctx, in)
				},
				AfterCreateTeam: team("AfterCreateTeam"),
				BeforeUpdateTeam: func(_ context.Context, in org.BeforeTeamUpdate) (*org.TeamOverride, error) {
					record("BeforeUpdateTeam", in.Team.Name, *in.Updates.Name)
					return nil, nil
				},
				AfterUpdateTeam: team("AfterUpdateTeam"), BeforeDeleteTeam: team("BeforeDeleteTeam"), AfterDeleteTeam: team("AfterDeleteTeam"),
				BeforeAddTeamMember: teamMember("BeforeAddTeamMember"), AfterAddTeamMember: teamMember("AfterAddTeamMember"),
				BeforeRemoveTeamMember: teamMember("BeforeRemoveTeamMember"), AfterRemoveTeamMember: teamMember("AfterRemoveTeamMember"),
				BeforeUpdateOrganization: func(_ context.Context, in org.BeforeProfileUpdate) (*org.ProfileUpdate, error) {
					record("BeforeUpdateOrganization", *in.Organization.Name, in.Member.UserID)
					return nil, nil
				},
				AfterUpdateOrganization: func(_ context.Context, in org.AfterProfileUpdate) error {
					record("AfterUpdateOrganization", in.Organization.Name, in.Member.UserID)
					return nil
				},
				BeforeDeleteOrganization: deletion("BeforeDeleteOrganization"), AfterDeleteOrganization: deletion("AfterDeleteOrganization"),
				BeforeCreateInvitation: func(_ context.Context, in org.InvitationCreationEvent) (*org.InvitationChanges, error) {
					record("BeforeCreateInvitation", in.Invitation.Email, in.Invitation.Role, in.Inviter.ID)
					return nil, nil
				},
				AfterCreateInvitation:  decision("AfterCreateInvitation"),
				BeforeAcceptInvitation: decision("BeforeAcceptInvitation"), AfterAcceptInvitation: decision("AfterAcceptInvitation"),
				BeforeRejectInvitation: decision("BeforeRejectInvitation"), AfterRejectInvitation: decision("AfterRejectInvitation"),
				BeforeCancelInvitation: decision("BeforeCancelInvitation"), AfterCancelInvitation: decision("AfterCancelInvitation"),
			})
			must(err)
			owner := organizationRoleClient(t, store, service, ada)
			created, err := owner.CreateOrganization(ctx, client.CreateOrganizationRequest{Name: "Acme", Slug: "acme"})
			must(err)
			step("BeforeCreateOrganization:acme:Ada", "BeforeAddMember:Ada:owner:acme", "BeforeCreateTeam:Acme:acme:no",
				"AfterAddMember:Ada:owner:yes", "AfterCreateTeam:Acme:acme:yes", "AfterCreateOrganization:acme:Ada:owner")
			renamed := "Acme Labs"
			_, err = owner.UpdateOrganization(ctx, created.ID, org.ProfileUpdate{Name: &renamed})
			must(err)
			step("BeforeUpdateOrganization:Acme Labs:Ada", "AfterUpdateOrganization:Acme Labs:Ada")
			invitations := map[string]*org.Invitation{}
			for _, who := range []string{"grace", "max", "ned"} {
				inv, err := owner.InviteOrganizationMember(ctx, client.InviteOrganizationMemberRequest{Email: who + "@example.test", Roles: []string{"member"}, OrganizationID: created.ID})
				must(err)
				invitations[who] = inv
				step("BeforeCreateInvitation:"+who+"@example.test:member:Ada", "AfterCreateInvitation:"+who+"@example.test:acme:")
			}
			_, err = organizationRoleClient(t, store, service, grace).AcceptOrganizationInvitation(ctx, invitations["grace"].ID)
			must(err)
			step("BeforeAcceptInvitation:grace@example.test:acme:", "AfterAcceptInvitation:grace@example.test:acme:Grace")
			_, err = organizationRoleClient(t, store, service, max).RejectOrganizationInvitation(ctx, invitations["max"].ID)
			must(err)
			step("BeforeRejectInvitation:max@example.test:acme:", "AfterRejectInvitation:max@example.test:acme:")
			_, err = owner.CancelOrganizationInvitation(ctx, invitations["ned"].ID)
			must(err)
			step("BeforeCancelInvitation:ned@example.test:acme:", "AfterCancelInvitation:ned@example.test:acme:")
			_ = ned
			linMember, err := service.AddMember(ctx, org.AddMemberRequest{OrganizationID: created.ID, UserID: lin.UserID, Roles: []string{"member"}})
			must(err)
			step("BeforeAddMember:Lin:member:acme", "AfterAddMember:Lin:member:yes")
			_, err = owner.UpdateOrganizationMemberRole(ctx, org.UpdateMemberRoleRequest{OrganizationID: created.ID, MemberID: linMember.ID, Roles: []string{"admin"}})
			must(err)
			step("BeforeUpdateMemberRole:Lin:member:admin", "AfterUpdateMemberRole:Lin:admin:member")
			design, err := owner.CreateTeam(ctx, "Design", created.ID)
			must(err)
			step("BeforeCreateTeam:Design:acme:no", "AfterCreateTeam:Design:acme:yes")
			_, err = owner.UpdateTeam(ctx, design.ID, "Product Design", created.ID)
			must(err)
			step("BeforeUpdateTeam:Design:Product Design", "AfterUpdateTeam:Product Design:acme:yes")
			membership := client.TeamMembershipRequest{OrganizationID: created.ID, TeamID: design.ID, UserID: grace.UserID}
			_, err = owner.AddTeamMember(ctx, membership)
			must(err)
			step("BeforeAddTeamMember:Grace:Product Design:grace@example.test", "AfterAddTeamMember:Grace:Product Design:grace@example.test")
			must(owner.RemoveTeamMember(ctx, membership))
			step("BeforeRemoveTeamMember:Grace:Product Design:grace@example.test", "AfterRemoveTeamMember:Grace:Product Design:grace@example.test")
			must(owner.RemoveTeam(ctx, design.ID, created.ID))
			step("BeforeDeleteTeam:Product Design:acme:yes", "AfterDeleteTeam:Product Design:acme:yes")
			_, err = owner.RemoveOrganizationMember(ctx, linMember.ID, created.ID)
			must(err)
			step("BeforeRemoveMember:Lin:lin@example.test:acme", "AfterRemoveMember:Lin:lin@example.test:acme")
			_, err = owner.DeleteOrganization(ctx, created.ID)
			must(err)
			step("BeforeDeleteOrganization:acme:Ada", "AfterDeleteOrganization:acme:Ada")
			mu.Lock()
			defer mu.Unlock()
			if len(fired) != 30 {
				t.Fatal("not every organization hook ran", len(fired), fired)
			}
			var n int
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT COUNT(*) FROM "organization" WHERE "id"=?`), created.ID).Scan(&n))
			if n != 0 {
				t.Fatal("the organization survived its deletion")
			}
		})
	}
}

func boolText(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
