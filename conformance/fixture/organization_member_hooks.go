package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"

	auth "github.com/Plain-Org/plain-auth"
	org "github.com/Plain-Org/plain-auth/plugins/organization"
)

// configureMemberHooks records the six membership hooks as JSON lines. A
// promote@ account is granted admin, and blocked@, frozen@ and keeper@
// accounts are refused by the before hooks; audit@ fails after its grant.
func configureMemberHooks(o *org.Options, path string) {
	record := func(entry map[string]any) error {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return err
		}
		defer file.Close()
		return json.NewEncoder(file).Encode(entry)
	}
	refused := func(u auth.User, prefix string) error {
		if strings.HasPrefix(u.Email, prefix+"@") {
			return errors.New("private member fixture")
		}
		return nil
	}
	o.BeforeAddMember = func(_ context.Context, in org.BeforeMemberAddition) (*org.MemberOverride, error) {
		if err := record(map[string]any{"stage": "before-add", "member": in.Member, "user": in.User, "organization": in.Organization}); err != nil {
			return nil, err
		}
		if err := refused(in.User, "blocked"); err != nil {
			return nil, err
		}
		if strings.HasPrefix(in.User.Email, "promote@") {
			return &org.MemberOverride{Roles: []string{"admin"}}, nil
		}
		return nil, nil
	}
	o.AfterAddMember = func(_ context.Context, in org.AfterMemberAddition) error {
		if err := record(map[string]any{"stage": "after-add", "member": in.Member, "user": in.User, "organization": in.Organization}); err != nil {
			return err
		}
		return refused(in.User, "audit")
	}
	o.BeforeRemoveMember = func(_ context.Context, in org.MemberRemoval) error {
		if err := record(map[string]any{"stage": "before-remove", "member": in.Member, "user": in.User, "organization": in.Organization}); err != nil {
			return err
		}
		return refused(in.User, "keeper")
	}
	o.AfterRemoveMember = func(_ context.Context, in org.MemberRemoval) error {
		return record(map[string]any{"stage": "after-remove", "member": in.Member, "user": in.User, "organization": in.Organization})
	}
	o.BeforeUpdateMemberRole = func(_ context.Context, in org.BeforeMemberRoleUpdate) (*org.MemberOverride, error) {
		if err := record(map[string]any{"stage": "before-role", "member": in.Member, "user": in.User, "organization": in.Organization, "newRole": in.NewRole}); err != nil {
			return nil, err
		}
		return nil, refused(in.User, "frozen")
	}
	o.AfterUpdateMemberRole = func(_ context.Context, in org.AfterMemberRoleUpdate) error {
		return record(map[string]any{"stage": "after-role", "member": in.Member, "user": in.User, "organization": in.Organization, "previousRole": in.PreviousRole})
	}
}
