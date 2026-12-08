package main

import (
	"os"

	authn "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/organization"
)

// fixtureOrganizationFields declares the organization, member, invitation and
// team fields the cross-runtime field comparison configures on both sides.
func fixtureOrganizationFields() organization.ModelFields {
	if os.Getenv("CONFORMANCE_ORG_FIELDS") != "1" {
		return organization.ModelFields{}
	}
	return organization.ModelFields{
		Organization: map[string]organization.ModelField{
			"tier":  {Type: authn.FieldString, Column: "org_tier", Default: "free"},
			"seats": {Type: authn.FieldNumber, ServerOnly: true, Default: 5},
		},
		Member:     map[string]organization.ModelField{"title": {Type: authn.FieldString, Default: "staff"}},
		Invitation: map[string]organization.ModelField{"note": {Type: authn.FieldString}, "labels": {Type: organization.RoleStringArray}},
		Team:       map[string]organization.ModelField{"color": {Type: authn.FieldString}},
	}
}
