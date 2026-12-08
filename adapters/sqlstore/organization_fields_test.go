package sqlstore

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/client"
	org "github.com/Plain-Org/plain-auth/plugins/organization"
	"github.com/Plain-Org/plain-auth/schema"
)

// Organizations, members, invitations and teams take declared columns from
// their routes and return them in every response and hook.
func TestOrganizationAdditionalFields(t *testing.T) {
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
			var computed int
			fields := org.ModelFields{
				Organization: map[string]org.ModelField{
					"tier":    {Type: auth.FieldString, Column: "org_tier", Required: true, Default: "free"},
					"seats":   {Type: auth.FieldNumber, ServerOnly: true, Default: func() int { computed++; return 10 * computed }},
					"secret":  {Type: auth.FieldString, Column: "org_secret", Hidden: true},
					"renewAt": {Type: auth.FieldDate, Column: "renew_at"},
				},
				Member:     map[string]org.ModelField{"title": {Type: auth.FieldString, Default: "staff"}},
				Invitation: map[string]org.ModelField{"note": {Type: auth.FieldString}, "labels": {Type: org.RoleStringArray}},
				Team: map[string]org.ModelField{"color": {Type: auth.FieldString, Default: "gray"},
					"rank": {Type: auth.FieldNumber, ServerOnly: true, Required: true, Default: 1}},
			}
			store, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"organization-teams"}, schema.Options{AdditionalFields: schema.AdditionalFields{
				Organization: fields.Organization, Member: fields.Member, Invitation: fields.Invitation, Team: fields.Team,
			}})
			must(err)
			t.Cleanup(func() { store.Close() })
			now := time.Now().UTC().Truncate(time.Millisecond)
			account := func(id string) auth.Session {
				t.Helper()
				user := auth.User{ID: id, Name: id, Email: strings.ToLower(id) + "@example.test", EmailVerified: true, CreatedAt: now, UpdatedAt: now}
				session := auth.StoredSession{Session: auth.Session{ID: id + "-s", Token: id + "-t", UserID: id, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
				must(store.CreateUser(ctx, user, "", &session))
				return session.Session
			}
			ada, grace, carol := account("Ada"), account("Grace"), account("Carol")
			var seen []any
			var proposed, drafted, deleted map[string]any
			service, err := org.NewService(org.Options{
				Store: store, Teams: &org.TeamOptions{}, AdditionalFields: fields,
				// A record not saved yet reaches its hook with every value,
				// Hidden ones included.
				BeforeCreateOrganization: func(_ context.Context, in org.BeforeOrganizationCreation) (*org.ProfileUpdate, error) {
					proposed = in.Organization.AdditionalFields
					return nil, nil
				},
				BeforeCreateInvitation: func(_ context.Context, in org.InvitationCreationEvent) (*org.InvitationChanges, error) {
					drafted = in.Invitation.AdditionalFields
					return nil, nil
				},
				AfterDeleteTeam: func(_ context.Context, in org.TeamChange) error {
					deleted = in.Team.AdditionalFields
					return nil
				},
				AfterCreateOrganization: func(_ context.Context, in org.AfterOrganizationCreation) error {
					seen = append(seen, in.Organization.AdditionalFields, in.Member.AdditionalFields)
					return nil
				},
				AfterCreateTeam: func(_ context.Context, in org.TeamChange) error {
					seen = append(seen, in.Team.AdditionalFields)
					return nil
				},
				BeforeRemoveMember: func(_ context.Context, in org.MemberRemoval) error {
					seen = append(seen, in.Member.AdditionalFields)
					return nil
				},
			})
			must(err)
			sdk := organizationRoleClient(t, store, service, ada)
			call := func(method, path string, body any) map[string]any {
				t.Helper()
				var out map[string]any
				must(sdk.Do(ctx, method, path, body, &out))
				return out
			}
			refused := func(path string, body any, message string) {
				t.Helper()
				var e *auth.APIError
				if err := sdk.Do(ctx, "POST", path, body, nil); !errors.As(err, &e) || e.Code != "VALIDATION_ERROR" || !strings.Contains(e.Message, message) {
					t.Fatalf("%s: got %v, expected a validation error naming %s", path, err, message)
				}
			}
			has := func(value map[string]any, want map[string]any) {
				t.Helper()
				for name, expected := range want {
					got, present := value[name]
					if expected == nil {
						if present {
							t.Fatalf("%s returned: %#v", name, value)
						}
						continue
					}
					if !reflect.DeepEqual(got, expected) {
						t.Fatalf("%s = %#v, expected %#v in %#v", name, got, expected, value)
					}
				}
			}

			// A field clients may not write takes its default, a hidden field is
			// stored but not returned, and a date is returned in UTC.
			created := call("POST", "/organization/create", map[string]any{"name": "Acme", "slug": "acme", "tier": "pro", "seats": 999, "secret": "s1", "renewAt": "2026-05-01T10:00:00.5+02:00"})
			has(created, map[string]any{"tier": "pro", "seats": 10.0, "secret": nil, "renewAt": "2026-05-01T08:00:00.500Z"})
			has(created["members"].([]any)[0].(map[string]any), map[string]any{"title": "staff"})
			id := created["id"].(string)
			var secret string
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT "org_secret" FROM "organization" WHERE "id"=?`), id).Scan(&secret))
			if secret != "s1" || computed != 1 {
				t.Fatal("hidden value or computed default not written once", secret, computed)
			}
			if proposed["secret"] != "s1" || proposed["tier"] != "pro" || proposed["seats"] != int64(10) {
				t.Fatal("the creation hook did not see the values about to be written", proposed)
			}
			// The default team's hook runs before the organization's.
			if len(seen) != 3 || seen[0].(map[string]any)["color"] != "gray" || seen[1].(map[string]any)["tier"] != "pro" ||
				seen[1].(map[string]any)["seats"] != int64(10) || seen[1].(map[string]any)["secret"] != nil || seen[2].(map[string]any)["title"] != "staff" {
				t.Fatalf("hooks saw %#v", seen)
			}
			refused("/organization/create", map[string]any{"name": "Beta", "slug": "beta"}, "[body.tier]")
			refused("/organization/create", map[string]any{"name": "Beta", "slug": "beta", "tier": 5}, "[body.tier]")

			has(call("GET", "/organization/get-organization?organizationId="+id, nil), map[string]any{"tier": "pro", "seats": 10.0, "secret": nil})
			var list []map[string]any
			must(sdk.Do(ctx, "GET", "/organization/list", nil, &list))
			has(list[0], map[string]any{"tier": "pro"})
			full := call("GET", "/organization/get-full-organization?organizationId="+id, nil)
			has(full, map[string]any{"tier": "pro"})
			has(full["members"].([]any)[0].(map[string]any), map[string]any{"title": "staff"})
			has(full["teams"].([]any)[0].(map[string]any), map[string]any{"color": "gray"})

			// An update writes the fields under data that clients may set.
			updated := call("POST", "/organization/update", map[string]any{"organizationId": id, "data": map[string]any{"tier": "enterprise", "seats": 5}})
			has(updated, map[string]any{"tier": "enterprise", "seats": 10.0, "name": "Acme"})
			refused("/organization/update", map[string]any{"organizationId": id, "data": map[string]any{"tier": 7}}, "[body.data.tier]")

			invitation := call("POST", "/organization/invite-member", map[string]any{"organizationId": id, "email": "grace@example.test", "role": "member", "note": "welcome", "labels": []string{"a", "b"}})
			has(invitation, map[string]any{"note": "welcome", "labels": []any{"a", "b"}})
			// The draft's values keep their parsed types, as other hooks get them.
			if labels, typed := drafted["labels"].(json.RawMessage); drafted["note"] != "welcome" || !typed || string(labels) != `["a","b"]` {
				t.Fatalf("the invitation hook did not see its typed fields: %#v", drafted)
			}
			refused("/organization/invite-member", map[string]any{"organizationId": id, "email": "carol@example.test", "role": "member", "labels": "a"}, "[body.labels]")
			var issued []map[string]any
			must(sdk.Do(ctx, "GET", "/organization/list-invitations?organizationId="+id, nil, &issued))
			has(issued[0], map[string]any{"note": "welcome", "labels": []any{"a", "b"}})
			graceSDK := organizationRoleClient(t, store, service, grace)
			var received []map[string]any
			must(graceSDK.Do(ctx, "GET", "/organization/list-user-invitations", nil, &received))
			has(received[0], map[string]any{"note": "welcome", "organizationName": "Acme"})
			if _, ok := received[0]["teamId"]; !ok {
				t.Fatal("teamId missing from a received invitation", received[0])
			}
			details := map[string]any{}
			must(graceSDK.Do(ctx, "GET", "/organization/get-invitation?id="+invitation["id"].(string), nil, &details))
			has(details, map[string]any{"note": "welcome", "organizationSlug": "acme", "inviterEmail": "ada@example.test"})
			decoded, err := graceSDK.OrganizationInvitation(ctx, invitation["id"].(string))
			must(err)
			if decoded.OrganizationSlug != "acme" || decoded.InviterEmail != "ada@example.test" ||
				!reflect.DeepEqual(decoded.AdditionalFields, map[string]any{"note": "welcome", "labels": []any{"a", "b"}}) {
				t.Fatal("the client decoded the invitation details wrongly", decoded.OrganizationSlug, decoded.InviterEmail, decoded.AdditionalFields)
			}
			var accepted map[string]any
			must(graceSDK.Do(ctx, "POST", "/organization/accept-invitation", map[string]any{"invitationId": invitation["id"]}, &accepted))
			has(accepted["invitation"].(map[string]any), map[string]any{"note": "welcome", "status": "accepted"})
			has(accepted["member"].(map[string]any), map[string]any{"title": "staff"})

			// A required field clients cannot send takes its default.
			team := call("POST", "/organization/create-team", map[string]any{"organizationId": id, "name": "Ops", "color": "blue", "rank": 9})
			has(team, map[string]any{"color": "blue", "rank": 1.0})
			has(call("POST", "/organization/update-team", map[string]any{"teamId": team["id"], "data": map[string]any{"organizationId": id, "color": "red"}}), map[string]any{"color": "red", "name": "Ops"})
			var teams []map[string]any
			must(sdk.Do(ctx, "GET", "/organization/list-teams?organizationId="+id, nil, &teams))
			if len(teams) != 2 || teams[0]["color"] == nil || teams[1]["color"] == nil {
				t.Fatal("teams listed without their fields", teams)
			}
			// A removed team reaches its hook with the fields it had.
			call("POST", "/organization/remove-team", map[string]any{"teamId": team["id"], "organizationId": id})
			if deleted["color"] != "red" {
				t.Fatal("the team removal hook did not see the team's fields", deleted)
			}

			// Server code may write fields clients cannot.
			member, err := service.AddMember(ctx, org.AddMemberRequest{OrganizationID: id, UserID: carol.UserID, Roles: []string{"member"}, AdditionalFields: map[string]any{"title": "contractor"}})
			must(err)
			if member.AdditionalFields["title"] != "contractor" {
				t.Fatal("trusted member fields", member.AdditionalFields)
			}
			// A field server code leaves out takes its default, even when required.
			trusted, err := service.CreateOrganization(ctx, org.CreateOrganizationRequest{UserID: carol.UserID, Name: "Side", Slug: "side", AdditionalFields: map[string]any{"seats": 3}})
			must(err)
			if trusted.AdditionalFields["seats"] != int64(3) || trusted.AdditionalFields["tier"] != "free" || trusted.Members[0].AdditionalFields["title"] != "staff" {
				t.Fatal("trusted organization fields", trusted.AdditionalFields, trusted.Members[0].AdditionalFields)
			}
			profile, err := service.UpdateOrganization(ctx, ada, id, org.ProfileUpdate{AdditionalFields: map[string]any{"seats": 4}})
			must(err)
			if profile.AdditionalFields["seats"] != int64(4) || profile.AdditionalFields["tier"] != "enterprise" {
				t.Fatal("trusted update fields", profile.AdditionalFields)
			}

			// The Go client sends and decodes the fields beside the model's own.
			viaClient, err := sdk.CreateOrganization(ctx, client.CreateOrganizationRequest{Name: "Gamma", Slug: "gamma", KeepCurrentActiveOrganization: true, AdditionalFields: map[string]any{"tier": "pro", "seats": 1}})
			must(err)
			if viaClient.AdditionalFields["tier"] != "pro" || viaClient.AdditionalFields["seats"] != int64(20) || viaClient.Members[0].AdditionalFields["title"] != "staff" {
				t.Fatal("client creation fields", viaClient.AdditionalFields, viaClient.Members[0].AdditionalFields)
			}
			changed, err := sdk.UpdateOrganization(ctx, viaClient.ID, org.ProfileUpdate{AdditionalFields: map[string]any{"tier": "enterprise", "seats": 1}})
			must(err)
			if changed.AdditionalFields["tier"] != "enterprise" || changed.AdditionalFields["seats"] != int64(20) || changed.Name != "Gamma" {
				t.Fatal("client update fields", changed)
			}

			var members map[string]any
			must(sdk.Do(ctx, "GET", "/organization/list-members?organizationId="+id, nil, &members))
			titles := map[string]any{}
			for _, m := range members["members"].([]any) {
				titles[m.(map[string]any)["userId"].(string)] = m.(map[string]any)["title"]
			}
			if !reflect.DeepEqual(titles, map[string]any{"Ada": "staff", "Grace": "staff", "Carol": "contractor"}) {
				t.Fatal("member list fields", titles)
			}
			has(call("GET", "/organization/get-active-member", nil), map[string]any{"title": "staff"})
			has(call("POST", "/organization/set-active", map[string]any{"organizationId": id}), map[string]any{"tier": "enterprise", "seats": 4.0})

			// A removed member and a deleted organization are returned with the
			// values they had.
			seen = nil
			removed := call("POST", "/organization/remove-member", map[string]any{"organizationId": id, "memberIdOrEmail": member.ID})
			has(removed["member"].(map[string]any), map[string]any{"title": "contractor"})
			if len(seen) != 1 || seen[0].(map[string]any)["title"] != "contractor" {
				t.Fatalf("removal hook saw %#v", seen)
			}
			has(call("POST", "/organization/delete", map[string]any{"organizationId": id}), map[string]any{"tier": "enterprise", "seats": 4.0, "secret": nil})
			if computed != 2 {
				t.Fatal("computed default ran on a write that did not create an organization", computed)
			}
		})
	}
}

// Hidden values stay out of responses even when no declared field is
// readable.
func TestOrganizationHiddenOnlyFields(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			fields := org.ModelFields{
				Organization: map[string]org.ModelField{"billingRef": {Type: auth.FieldString, Hidden: true, ServerOnly: true, Default: func() string { return "generated" }}},
				Member:       map[string]org.ModelField{"note": {Type: auth.FieldString, Hidden: true, Default: "private"}},
			}
			store, err := OpenWithOptions(ctx, dialect, organizationTestDSN(t, dialect), []string{"organization"}, schema.Options{AdditionalFields: schema.AdditionalFields{
				Organization: fields.Organization, Member: fields.Member,
			}})
			must(err)
			t.Cleanup(func() { store.Close() })
			now := time.Now().UTC().Truncate(time.Millisecond)
			session := auth.StoredSession{Session: auth.Session{ID: "Ada-s", Token: "Ada-t", UserID: "Ada", CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
			must(store.CreateUser(ctx, auth.User{ID: "Ada", Name: "Ada", Email: "ada@example.test", EmailVerified: true, CreatedAt: now, UpdatedAt: now}, "", &session))
			var committed, added map[string]any
			service, err := org.NewService(org.Options{Store: store, AdditionalFields: fields,
				AfterCreateOrganization: func(_ context.Context, in org.AfterOrganizationCreation) error {
					committed, added = in.Organization.AdditionalFields, in.Member.AdditionalFields
					return nil
				}})
			must(err)
			var created map[string]any
			must(organizationRoleClient(t, store, service, session.Session).Do(ctx, "POST", "/organization/create", map[string]any{"name": "Acme", "slug": "acme", "billingRef": "client"}, &created))
			member := created["members"].([]any)[0].(map[string]any)
			if _, leaked := created["billingRef"]; leaked {
				t.Fatal("a hidden organization field was returned", created)
			}
			if _, leaked := member["note"]; leaked {
				t.Fatal("a hidden member field was returned", member)
			}
			var ref, note string
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT "billingRef" FROM "organization" WHERE "id"=?`), created["id"]).Scan(&ref))
			must(store.db.QueryRowContext(ctx, store.bind(`SELECT "note" FROM "member" WHERE "organizationId"=?`), created["id"]).Scan(&note))
			if ref != "generated" || note != "private" {
				t.Fatal("hidden values were not written", ref, note)
			}
			// A saved record reaches a hook without its Hidden values.
			if len(committed) != 0 || len(added) != 0 {
				t.Fatal("an after hook received hidden values", committed, added)
			}
			trusted, err := service.CreateOrganization(ctx, org.CreateOrganizationRequest{UserID: "Ada", Name: "Side", Slug: "side"})
			must(err)
			if len(trusted.AdditionalFields) != 0 || len(trusted.Members[0].AdditionalFields) != 0 {
				t.Fatal("server code received hidden values", trusted.AdditionalFields, trusted.Members[0].AdditionalFields)
			}
		})
	}
}
