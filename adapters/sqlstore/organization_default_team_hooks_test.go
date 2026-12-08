package sqlstore

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	org "github.com/Plain-Org/plain-auth/plugins/organization"
	"github.com/Plain-Org/plain-auth/schema"
)

// Run the team creation hooks for the default team created with an organization.
func TestOrganizationDefaultTeamHooks(t *testing.T) {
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
			dsn := organizationTestDSN(t, dialect)
			store, err := OpenWithOptions(ctx, dialect, dsn, []string{"organization-teams"}, schema.Options{})
			must(err)
			t.Cleanup(func() { store.Close() })
			count := func(q string, args ...any) int {
				t.Helper()
				var n int
				must(store.db.QueryRowContext(ctx, store.bind(q), args...).Scan(&n))
				return n
			}
			now := time.Now().UTC().Truncate(time.Millisecond)
			account := func(id string) auth.Session {
				t.Helper()
				user := auth.User{ID: id, Name: id, Email: id + "@example.test", CreatedAt: now, UpdatedAt: now}
				session := auth.StoredSession{Session: auth.Session{ID: id + "-s", Token: id + "-t", UserID: id, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
				must(store.CreateUser(ctx, user, "", &session))
				return session.Session
			}
			ada, grace := account("Ada"), account("Grace")
			var mu sync.Mutex
			var events []string
			record := func(e string) { mu.Lock(); events = append(events, e); mu.Unlock() }
			seen := func() string { mu.Lock(); defer mu.Unlock(); s := strings.Join(events, ","); events = nil; return s }
			var beforeErr error
			options := func(disable bool) org.Options {
				return org.Options{
					Store: store, Teams: &org.TeamOptions{DisableDefaultTeam: disable},
					BeforeCreateTeam: func(_ context.Context, in org.TeamChange) (*org.TeamOverride, error) {
						record("before-team:" + in.Team.ID + ":" + in.Team.Name + ":" + in.User.ID + ":" + in.Organization.Slug)
						name := in.Team.Name + " HQ"
						return &org.TeamOverride{Name: &name}, beforeErr
					},
					AfterCreateTeam: func(_ context.Context, in org.TeamChange) error {
						record("after-team:" + in.Team.Name + ":" + in.User.ID)
						return nil
					},
					AfterAddMember:          func(_ context.Context, in org.AfterMemberAddition) error { record("after-member"); return nil },
					AfterCreateOrganization: func(context.Context, org.AfterOrganizationCreation) error { record("after-organization"); return nil },
				}
			}
			service, err := org.NewService(options(false))
			must(err)

			// The default team runs the team hooks between the member and organization hooks.
			created, err := organizationRoleClient(t, store, service, ada).CreateOrganization(ctx, client.CreateOrganizationRequest{Name: "Acme", Slug: "acme"})
			must(err)
			if got := seen(); got != "before-team::Acme:Ada:acme,after-member,after-team:Acme HQ:Ada,after-organization" {
				t.Fatal("unexpected default team hooks", got)
			}
			var teamID string
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT "id" FROM "team" WHERE "organizationId"=? AND "name"='Acme HQ'`), created.ID).Scan(&teamID))
			if count(`SELECT COUNT(*) FROM "teamMember" WHERE "teamId"=? AND "userId"=?`, teamID, ada.UserID) != 1 ||
				count(`SELECT COUNT(*) FROM "session" WHERE "id"=? AND "activeTeamId"=?`, ada.ID, teamID) != 1 {
				t.Fatal("the renamed default team was not joined and selected")
			}

			// Trusted creation runs the same hooks for the named user.
			_, err = service.CreateOrganization(ctx, org.CreateOrganizationRequest{UserID: grace.UserID, Name: "Server", Slug: "server"})
			must(err)
			if got := seen(); got != "before-team::Server:Grace:server,after-member,after-team:Server HQ:Grace,after-organization" {
				t.Fatal("unexpected trusted default team hooks", got)
			}

			// A failing default team hook stores no organization.
			beforeErr = errors.New("team naming service unavailable")
			if _, err = service.CreateOrganization(ctx, org.CreateOrganizationRequest{UserID: grace.UserID, Name: "Failed", Slug: "failed"}); !errors.Is(err, beforeErr) {
				t.Fatal("lost the default team hook error", err)
			}
			beforeErr = nil
			seen()
			if count(`SELECT COUNT(*) FROM "organization" WHERE "slug"='failed'`) != 0 {
				t.Fatal("a cancelled default team left its organization")
			}

			// Without a default team the team hooks do not run during creation.
			bare, err := org.NewService(options(true))
			must(err)
			_, err = bare.CreateOrganization(ctx, org.CreateOrganizationRequest{UserID: grace.UserID, Name: "Bare", Slug: "bare"})
			must(err)
			if got := seen(); got != "after-member,after-organization" {
				t.Fatal("a disabled default team ran the team hooks", got)
			}
		})
	}
}

// Teams.CreateDefaultTeam names the creator's default team after
// BeforeCreateTeam, with the organization, the creator, the proposal and,
// over HTTP, the session and request; nil keeps the proposal, an error
// stores nothing, and the team is joined and selected unless the caller
// keeps their selection. It cannot be combined with DisableDefaultTeam.
func TestOrganizationCustomDefaultTeam(t *testing.T) {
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
			count := func(q string, args ...any) int {
				t.Helper()
				var n int
				must(store.db.QueryRowContext(ctx, store.bind(q), args...).Scan(&n))
				return n
			}
			now := time.Now().UTC().Truncate(time.Millisecond)
			account := func(id string) auth.Session {
				t.Helper()
				user := auth.User{ID: id, Name: id, Email: strings.ToLower(id) + "@example.test", CreatedAt: now, UpdatedAt: now}
				session := auth.StoredSession{Session: auth.Session{ID: id + "-s", Token: id + "-t", UserID: id, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
				must(store.CreateUser(ctx, user, "", &session))
				return session.Session
			}
			ada, grace := account("Ada"), account("Grace")
			var mu sync.Mutex
			var events []string
			var inputs []org.DefaultTeamInput
			record := func(e string) { mu.Lock(); events = append(events, e); mu.Unlock() }
			seen := func() string { mu.Lock(); defer mu.Unlock(); s := strings.Join(events, ","); events = nil; return s }
			var keep bool
			var fail error
			options := org.Options{Store: store, Teams: &org.TeamOptions{CreateDefaultTeam: func(_ context.Context, in org.DefaultTeamInput) (*org.TeamOverride, error) {
				mu.Lock()
				inputs = append(inputs, in)
				mu.Unlock()
				record("custom")
				if fail != nil {
					return nil, fail
				}
				if keep {
					return nil, nil
				}
				name := in.Organization.Name + " Workspace"
				return &org.TeamOverride{Name: &name}, nil
			}},
				BeforeCreateTeam: func(_ context.Context, in org.TeamChange) (*org.TeamOverride, error) {
					record("before-team")
					name := in.Team.Name + " HQ"
					return &org.TeamOverride{Name: &name}, nil
				},
				AfterCreateTeam: func(_ context.Context, in org.TeamChange) error {
					record("after-team:" + in.Team.Name)
					return nil
				},
				AfterAddMember:          func(context.Context, org.AfterMemberAddition) error { record("after-member"); return nil },
				AfterCreateOrganization: func(context.Context, org.AfterOrganizationCreation) error { record("after-organization"); return nil },
			}
			service, err := org.NewService(options)
			must(err)
			sdk := organizationRoleClient(t, store, service, ada)
			created, err := sdk.CreateOrganization(ctx, client.CreateOrganizationRequest{Name: "Acme", Slug: "acme"})
			must(err)
			if got := seen(); got != "before-team,custom,after-member,after-team:Acme Workspace,after-organization" {
				t.Fatal("unexpected default team order", got)
			}
			in := inputs[len(inputs)-1]
			if in.Organization.ID != created.ID || in.Organization.Slug != "acme" || in.User.ID != ada.UserID || in.Team.Name != "Acme HQ" || in.Team.ID != "" ||
				in.Session == nil || in.Session.Session.ID != ada.ID || in.Request == nil || !strings.HasSuffix(in.Request.URL.Path, "/organization/create") {
				t.Fatalf("the default team creator got %+v", in)
			}
			var teamID string
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT "id" FROM "team" WHERE "organizationId"=?`), created.ID).Scan(&teamID))
			if count(`SELECT COUNT(*) FROM "team" WHERE "organizationId"=? AND "name"='Acme Workspace'`, created.ID) != 1 ||
				count(`SELECT COUNT(*) FROM "teamMember" WHERE "teamId"=? AND "userId"=?`, teamID, ada.UserID) != 1 ||
				count(`SELECT COUNT(*) FROM "session" WHERE "id"=? AND "activeTeamId"=?`, ada.ID, teamID) != 1 {
				t.Fatal("the custom default team was not saved, joined and selected")
			}
			// Nil keeps the proposal.
			keep = true
			beta, err := sdk.CreateOrganization(ctx, client.CreateOrganizationRequest{Name: "Beta", Slug: "beta"})
			must(err)
			keep = false
			if count(`SELECT COUNT(*) FROM "team" WHERE "organizationId"=? AND "name"='Beta HQ'`, beta.ID) != 1 {
				t.Fatal("a nil answer did not keep the proposed name")
			}
			seen()
			// An error stores nothing and keeps the selection.
			var activeBefore *string
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT "activeOrganizationId" FROM "session" WHERE "id"=?`), ada.ID).Scan(&activeBefore))
			fail = errors.New("team naming unavailable")
			if _, err := sdk.CreateOrganization(ctx, client.CreateOrganizationRequest{Name: "Gamma", Slug: "gamma"}); err == nil {
				t.Fatal("a failing default team creator created the organization")
			}
			fail = nil
			seen()
			var activeAfter *string
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT "activeOrganizationId" FROM "session" WHERE "id"=?`), ada.ID).Scan(&activeAfter))
			if count(`SELECT COUNT(*) FROM "organization" WHERE "slug"='gamma'`) != 0 || count(`SELECT COUNT(*) FROM "team" WHERE "name"='Gamma Workspace'`) != 0 ||
				activeBefore == nil || activeAfter == nil || *activeBefore != *activeAfter {
				t.Fatal("a failed default team left rows or changed the selection")
			}
			// Keeping the current selection creates the team without selecting it.
			kept, err := sdk.CreateOrganization(ctx, client.CreateOrganizationRequest{Name: "Delta", Slug: "delta", KeepCurrentActiveOrganization: true})
			must(err)
			seen()
			var delta string
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT "id" FROM "team" WHERE "organizationId"=?`), kept.ID).Scan(&delta))
			if count(`SELECT COUNT(*) FROM "session" WHERE "id"=? AND "activeTeamId"=?`, ada.ID, delta) != 0 {
				t.Fatal("a kept selection selected the new default team")
			}
			// Trusted creation has no session or request.
			trusted, err := service.CreateOrganization(ctx, org.CreateOrganizationRequest{UserID: grace.UserID, Name: "Server", Slug: "server"})
			must(err)
			in = inputs[len(inputs)-1]
			if in.Session != nil || in.Request != nil || in.User.Email != "grace@example.test" ||
				count(`SELECT COUNT(*) FROM "team" WHERE "organizationId"=? AND "name"='Server Workspace'`, trusted.ID) != 1 ||
				count(`SELECT COUNT(*) FROM "session" WHERE "id"=? AND "activeTeamId" IS NOT NULL`, grace.ID) != 0 {
				t.Fatalf("a trusted creation gave the creator %+v", in)
			}
			// The creator cannot be combined with a disabled default team.
			disabled := options
			disabled.Teams = &org.TeamOptions{DisableDefaultTeam: true, CreateDefaultTeam: options.Teams.CreateDefaultTeam}
			if _, err := org.NewService(disabled); err == nil {
				t.Fatal("CreateDefaultTeam was accepted with DisableDefaultTeam")
			}
		})
	}
}
