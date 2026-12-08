package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"

	org "github.com/Plain-Org/plain-auth/plugins/organization"
)

// configureTeamHooks records the ten team hooks as JSON lines. Created and
// renamed teams get a lower-case, dash-joined name; a blocked team is not
// created, a protected team is not deleted, a keeper@ account is not
// removed from a team, and an after-failure team fails after it is stored.
func configureTeamHooks(o *org.Options, path string) {
	record := func(entry map[string]any) error {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return err
		}
		defer file.Close()
		return json.NewEncoder(file).Encode(entry)
	}
	slug := func(name string) *string {
		v := strings.Join(strings.Fields(strings.ToLower(name)), "-")
		return &v
	}
	refuse := errors.New("private team fixture")
	o.BeforeCreateTeam = func(_ context.Context, in org.TeamChange) (*org.TeamOverride, error) {
		if err := record(map[string]any{"stage": "before-create", "team": in.Team, "user": in.User, "organization": in.Organization}); err != nil {
			return nil, err
		}
		if in.Team.Name == "blocked" {
			return nil, refuse
		}
		return &org.TeamOverride{Name: slug(in.Team.Name)}, nil
	}
	o.AfterCreateTeam = func(_ context.Context, in org.TeamChange) error {
		if err := record(map[string]any{"stage": "after-create", "team": in.Team, "user": in.User, "organization": in.Organization}); err != nil {
			return err
		}
		if in.Team.Name == "after-failure" {
			return refuse
		}
		return nil
	}
	o.BeforeUpdateTeam = func(_ context.Context, in org.BeforeTeamUpdate) (*org.TeamOverride, error) {
		updates := map[string]any{}
		if in.Updates.Name != nil {
			updates["name"] = *in.Updates.Name
		}
		if err := record(map[string]any{"stage": "before-update", "team": in.Team, "updates": updates, "user": in.User, "organization": in.Organization}); err != nil {
			return nil, err
		}
		if in.Updates.Name == nil {
			return nil, nil
		}
		return &org.TeamOverride{Name: slug(*in.Updates.Name)}, nil
	}
	o.AfterUpdateTeam = func(_ context.Context, in org.TeamChange) error {
		return record(map[string]any{"stage": "after-update", "team": in.Team, "user": in.User, "organization": in.Organization})
	}
	o.BeforeDeleteTeam = func(_ context.Context, in org.TeamChange) error {
		if err := record(map[string]any{"stage": "before-delete", "team": in.Team, "user": in.User, "organization": in.Organization}); err != nil {
			return err
		}
		if in.Team.Name == "protected" {
			return refuse
		}
		return nil
	}
	o.AfterDeleteTeam = func(_ context.Context, in org.TeamChange) error {
		return record(map[string]any{"stage": "after-delete", "team": in.Team, "user": in.User, "organization": in.Organization})
	}
	membership := func(stage string, refuseKeeper bool) func(context.Context, org.TeamMembershipChange) error {
		return func(_ context.Context, in org.TeamMembershipChange) error {
			if err := record(map[string]any{"stage": stage, "member": in.Member, "team": in.Team, "user": in.User, "organization": in.Organization}); err != nil {
				return err
			}
			if refuseKeeper && strings.HasPrefix(in.User.Email, "keeper@") {
				return refuse
			}
			return nil
		}
	}
	o.BeforeAddTeamMember = membership("before-add-member", false)
	o.AfterAddTeamMember = membership("after-add-member", false)
	o.BeforeRemoveTeamMember = membership("before-remove-member", true)
	o.AfterRemoveTeamMember = membership("after-remove-member", false)
}
