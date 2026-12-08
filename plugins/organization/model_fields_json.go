package organization

import (
	"bytes"
	"encoding/json"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/internal/sessionfields"
)

// appendFields adds the additional fields a model's name rule allows to its
// encoded JSON object, as another runtime returns them beside the model's
// own fields.
func appendFields(base []byte, values map[string]any, allowed func(string) bool) ([]byte, error) {
	extras := make(map[string]any)
	for name, value := range values {
		if allowed(name) {
			extras[name] = value
		}
	}
	if len(extras) == 0 {
		return base, nil
	}
	b, err := json.Marshal(extras)
	if err != nil {
		return nil, err
	}
	if len(base) == 2 {
		return b, nil
	}
	base[len(base)-1] = ','
	return append(base, b[1:]...), nil
}

// extraFields reads the keys of an encoded model that its name rule allows,
// which are the additional fields a server returned.
func extraFields(b []byte, allowed func(string) bool) (map[string]any, error) {
	var all map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&all); err != nil {
		return nil, err
	}
	var extra map[string]any
	for name, value := range all {
		if !allowed(name) {
			continue
		}
		if n, ok := value.(json.Number); ok {
			if v, err := n.Int64(); err == nil {
				value = v
			}
		}
		if extra == nil {
			extra = make(map[string]any)
		}
		extra[name] = value
	}
	return extra, nil
}

type (
	organizationJSON Organization
	memberJSON       Member
	invitationJSON   Invitation
	teamJSON         Team
)

func (o Organization) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(organizationJSON(o))
	if err != nil {
		return nil, err
	}
	return appendFields(b, o.AdditionalFields, sessionfields.OrganizationNameOK)
}

func (o *Organization) UnmarshalJSON(b []byte) error {
	var v organizationJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.OrganizationNameOK)
	*o = Organization(v)
	o.AdditionalFields = extra
	return err
}

func (m Member) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(memberJSON(m))
	if err != nil {
		return nil, err
	}
	return appendFields(b, m.AdditionalFields, sessionfields.MemberNameOK)
}

func (m *Member) UnmarshalJSON(b []byte) error {
	var v memberJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.MemberNameOK)
	*m = Member(v)
	m.AdditionalFields = extra
	return err
}

func (i Invitation) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(invitationJSON(i))
	if err != nil {
		return nil, err
	}
	return appendFields(b, i.AdditionalFields, sessionfields.InvitationNameOK)
}

func (i *Invitation) UnmarshalJSON(b []byte) error {
	var v invitationJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.InvitationNameOK)
	*i = Invitation(v)
	i.AdditionalFields = extra
	return err
}

func (t Team) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(teamJSON(t))
	if err != nil {
		return nil, err
	}
	return appendFields(b, t.AdditionalFields, sessionfields.TeamNameOK)
}

func (t *Team) UnmarshalJSON(b []byte) error {
	var v teamJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.TeamNameOK)
	*t = Team(v)
	t.AdditionalFields = extra
	return err
}

// The types that embed a model encode the model's fields at their top
// level, so each one encodes the embedded model without its methods and
// adds its additional fields.

type createdOrganizationJSON struct {
	organizationJSON
	Members []Member `json:"members"`
}

func (c CreatedOrganization) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(createdOrganizationJSON{organizationJSON(c.Organization), c.Members})
	if err != nil {
		return nil, err
	}
	return appendFields(b, c.Organization.AdditionalFields, sessionfields.OrganizationNameOK)
}

func (c *CreatedOrganization) UnmarshalJSON(b []byte) error {
	var v createdOrganizationJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.OrganizationNameOK)
	*c = CreatedOrganization{Organization: Organization(v.organizationJSON), Members: v.Members}
	c.Organization.AdditionalFields = extra
	return err
}

type fullOrganizationJSON struct {
	organizationJSON
	Members     []MemberWithUser `json:"members"`
	Invitations []Invitation     `json:"invitations"`
	Teams       []Team           `json:"teams,omitzero"`
}

func (f FullOrganization) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(fullOrganizationJSON{organizationJSON(f.Organization), f.Members, f.Invitations, f.Teams})
	if err != nil {
		return nil, err
	}
	return appendFields(b, f.Organization.AdditionalFields, sessionfields.OrganizationNameOK)
}

func (f *FullOrganization) UnmarshalJSON(b []byte) error {
	var v fullOrganizationJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.OrganizationNameOK)
	*f = FullOrganization{Organization: Organization(v.organizationJSON), Members: v.Members, Invitations: v.Invitations, Teams: v.Teams}
	f.Organization.AdditionalFields = extra
	return err
}

type activeMemberJSON struct {
	memberJSON
	User MemberUser `json:"user"`
}

func (a ActiveMember) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(activeMemberJSON{memberJSON(a.Member), a.User})
	if err != nil {
		return nil, err
	}
	return appendFields(b, a.Member.AdditionalFields, sessionfields.MemberNameOK)
}

func (a *ActiveMember) UnmarshalJSON(b []byte) error {
	var v activeMemberJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.MemberNameOK)
	*a = ActiveMember{Member: Member(v.memberJSON), User: v.User}
	a.Member.AdditionalFields = extra
	return err
}

type invitationSenderJSON struct {
	memberJSON
	User auth.User `json:"user"`
}

func (s InvitationSender) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(invitationSenderJSON{memberJSON(s.Member), s.User})
	if err != nil {
		return nil, err
	}
	return appendFields(b, s.Member.AdditionalFields, sessionfields.MemberNameOK)
}

func (s *InvitationSender) UnmarshalJSON(b []byte) error {
	var v invitationSenderJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.MemberNameOK)
	*s = InvitationSender{Member: Member(v.memberJSON), User: v.User}
	s.Member.AdditionalFields = extra
	return err
}

type removedMemberJSON struct {
	memberJSON
	User *MemberUser `json:"user,omitempty"`
}

func (r RemovedMember) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(removedMemberJSON{memberJSON(r.Member), r.User})
	if err != nil {
		return nil, err
	}
	return appendFields(b, r.Member.AdditionalFields, sessionfields.MemberNameOK)
}

func (r *RemovedMember) UnmarshalJSON(b []byte) error {
	var v removedMemberJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.MemberNameOK)
	*r = RemovedMember{Member: Member(v.memberJSON), User: v.User}
	r.Member.AdditionalFields = extra
	return err
}

type receivedInvitationJSON struct {
	invitationJSON
	OrganizationName string `json:"organizationName"`
}

func (r ReceivedInvitation) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(receivedInvitationJSON{invitationJSON(r.Invitation), r.OrganizationName})
	if err != nil {
		return nil, err
	}
	return appendFields(b, r.Invitation.AdditionalFields, sessionfields.InvitationNameOK)
}

func (r *ReceivedInvitation) UnmarshalJSON(b []byte) error {
	var v receivedInvitationJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.InvitationNameOK)
	*r = ReceivedInvitation{Invitation: Invitation(v.invitationJSON), OrganizationName: v.OrganizationName}
	r.Invitation.AdditionalFields = extra
	return err
}

func (r teamInvitationRow) MarshalJSON() ([]byte, error) {
	inv := r.Invitation
	inv.TeamID = r.TeamID
	b, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	return withTeamID(b, r.TeamID), nil
}

// withTeamID adds a null teamId to an encoded invitation without a team, as
// the routes of an organization with teams always return the key.
func withTeamID(b []byte, team *string) []byte {
	if team != nil {
		return b
	}
	if len(b) == 2 {
		return []byte(`{"teamId":null}`)
	}
	return append(b[:len(b)-1], `,"teamId":null}`...)
}

type invitationDetailsJSON struct {
	invitationJSON
	OrganizationName string `json:"organizationName"`
	OrganizationSlug string `json:"organizationSlug"`
	InviterEmail     string `json:"inviterEmail"`
}

func (d InvitationDetails) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(invitationDetailsJSON{invitationJSON(d.Invitation), d.OrganizationName, d.OrganizationSlug, d.InviterEmail})
	if err != nil {
		return nil, err
	}
	return appendFields(b, d.Invitation.AdditionalFields, sessionfields.InvitationNameOK)
}

func (d *InvitationDetails) UnmarshalJSON(b []byte) error {
	var v invitationDetailsJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	extra, err := extraFields(b, sessionfields.InvitationNameOK)
	*d = InvitationDetails{ReceivedInvitation: ReceivedInvitation{Invitation: Invitation(v.invitationJSON), OrganizationName: v.OrganizationName}, OrganizationSlug: v.OrganizationSlug, InviterEmail: v.InviterEmail}
	d.Invitation.AdditionalFields = extra
	return err
}

// teamInvitationDetails is get-invitation's answer for an organization with
// teams.
type teamInvitationDetails struct{ *InvitationDetails }

func (d teamInvitationDetails) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(d.InvitationDetails)
	if err != nil {
		return nil, err
	}
	return withTeamID(b, d.TeamID), nil
}

// receivedTeamInvitation is a list-user-invitations item for an
// organization with teams.
type receivedTeamInvitation struct{ ReceivedInvitation }

func (r receivedTeamInvitation) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(r.ReceivedInvitation)
	if err != nil {
		return nil, err
	}
	return withTeamID(b, r.TeamID), nil
}

// fullTeamOrganization is get-full-organization's answer for an
// organization with teams.
type fullTeamOrganization struct {
	*FullOrganization
	Invitations []teamInvitationRow
}

func (f fullTeamOrganization) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(struct {
		organizationJSON
		Members     []MemberWithUser    `json:"members"`
		Invitations []teamInvitationRow `json:"invitations"`
		Teams       []Team              `json:"teams,omitzero"`
	}{organizationJSON(f.Organization), f.Members, f.Invitations, f.Teams})
	if err != nil {
		return nil, err
	}
	return appendFields(b, f.Organization.AdditionalFields, sessionfields.OrganizationNameOK)
}
