package sqlstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	authn "github.com/Plain-Org/plain-auth"
	org "github.com/Plain-Org/plain-auth/plugins/organization"
)

func (s *Store) WithOrganizationTeams(opts org.TeamOptions) (org.TeamStore, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	if opts.MaximumMembersPerTeam != nil {
		limit := *opts.MaximumMembersPerTeam
		opts.MaximumMembersPerTeam = &limit
	}
	copy := *s
	copy.teamOptions = &opts
	// This zero-row query validates all required extension columns at startup.
	rows, err := s.db.Query(s.bind(`SELECT t."memberCount",tm."membershipKey",ss."activeTeamId",i."teamId" FROM "team" t,"teamMember" tm,"session" ss,"invitation" i WHERE 1=0`))
	if err != nil {
		return nil, errors.New("sqlstore: organization teams require the organization-teams schema")
	}
	return &copy, rows.Close()
}

type teamTransaction struct {
	*Store
	ctx                   context.Context
	tx                    *sql.Tx
	actor                 org.TeamActor
	activeOrg, activeTeam string
}

func (s *Store) withTeamActor(ctx context.Context, a org.TeamActor, otherUser string, fn func(teamTransaction) error) error {
	return s.withTeamTransaction(ctx, &a, otherUser, fn)
}

func (s *Store) withTeamTransaction(ctx context.Context, actor *org.TeamActor, otherUser string, fn func(teamTransaction) error) error {
	if s.teamOptions == nil {
		return errors.New("sqlstore: organization teams are disabled")
	}
	var err error
	for range 3 {
		err = s.runTeamTransaction(ctx, actor, otherUser, fn)
		if !retryIdentity(err) {
			break
		}
	}
	return err
}
func (s *Store) runTeamTransaction(ctx context.Context, a *org.TeamActor, otherUser string, fn func(teamTransaction) error) error {
	tx, err := s.beginMembershipChange(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := teamTransaction{Store: s, ctx: ctx, tx: tx}
	if a != nil {
		t.actor = *a
		if err := t.lockActor(otherUser); err != nil {
			return err
		}
	}
	if err = fn(t); err != nil {
		return err
	}
	return tx.Commit()
}

func (t *teamTransaction) lockActor(otherUser string) error {
	s, ctx, tx, a := t.Store, t.ctx, t.tx, t.actor
	var err error
	// Lock both accounts in stable order before the organization. Account deletion takes the same account locks.
	if otherUser != "" && otherUser != a.UserID {
		users := []string{a.UserID, otherUser}
		slices.Sort(users)
		for _, id := range users {
			if err = s.lockAccount(ctx, tx, id); err != nil {
				if errors.Is(err, authn.ErrNotFound) {
					if id == a.UserID {
						return org.ErrUnauthenticated
					}
					return org.ErrTeamOrgMember
				}
				return err
			}
		}
	}
	if _, err = s.organizationActor(ctx, tx, a.UserID, a.SessionID, time.Now()); err != nil {
		return err
	}
	err = tx.QueryRowContext(ctx, s.bind(`SELECT COALESCE("activeOrganizationId",''),COALESCE("activeTeamId",'') FROM "session" WHERE "id"=? AND "userId"=?`), a.SessionID, a.UserID).Scan(&t.activeOrg, &t.activeTeam)
	return err
}

func (s *Store) ActiveTeam(ctx context.Context, a org.TeamActor) (*string, error) {
	var id *string
	query := `SELECT t."id" FROM "session" ss JOIN "team" t ON t."id"=ss."activeTeamId" AND t."organizationId"=ss."activeOrganizationId"
		JOIN "teamMember" tm ON tm."teamId"=t."id" AND tm."userId"=ss."userId"
		JOIN "member" m ON m."organizationId"=t."organizationId" AND m."userId"=ss."userId"
		WHERE ss."id"=? AND ss."userId"=?`
	err := s.db.QueryRowContext(ctx, s.bind(query), a.SessionID, a.UserID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return id, err
}

func (t teamTransaction) memberRole(orgID, userID string) (string, error) {
	var role string
	err := t.tx.QueryRowContext(t.ctx, t.bind(`SELECT "role" FROM "member" WHERE "organizationId"=? AND "userId"=?`), orgID, userID).Scan(&role)
	return role, err
}
func (t teamTransaction) organizationMember(explicit string, missing *authn.APIError) (string, string, error) {
	id := explicit
	if id == "" {
		id = t.activeOrg
	}
	if id == "" {
		return "", "", org.ErrNoActiveOrg
	}
	if err := t.lockOrganization(t.ctx, t.tx, id); err != nil {
		if errors.Is(err, org.ErrNotFound) {
			return "", "", missing
		}
		return "", "", err
	}
	role, err := t.memberRole(id, t.actor.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", missing
	}
	if err != nil {
		return "", "", err
	}
	return id, role, nil
}

func (t teamTransaction) authorizeOrg(explicit, resource, action string, missing, denied *authn.APIError) (string, error) {
	id, role, err := t.organizationMember(explicit, missing)
	if err != nil {
		return "", err
	}
	if err := t.requireOrganizationAction(t.ctx, t.tx, id, role, resource, action, denied); err != nil {
		return "", err
	}
	return id, nil
}

const teamFields = `t."id",t."name",t."organizationId",t."createdAt",t."updatedAt"`

func scanTeam(r rowScanner) (*org.Team, error) {
	var t org.Team
	err := r.Scan(&t.ID, &t.Name, &t.OrganizationID, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, org.ErrTeamNotFound
	}
	return &t, err
}
func (s *Store) findTeam(ctx context.Context, tx *sql.Tx, orgID, id string) (*org.Team, error) {
	return scanTeam(tx.QueryRowContext(ctx, s.bind(`SELECT `+teamFields+` FROM "team" t WHERE t."organizationId"=? AND t."id"=?`), orgID, id))
}
func (s *Store) insertTeam(ctx context.Context, tx *sql.Tx, orgID, name string, updated bool) (*org.Team, error) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	t := org.Team{ID: rand.Text(), Name: name, OrganizationID: orgID, CreatedAt: now}
	var date any
	if updated {
		t.UpdatedAt = &now
		date = s.date(now)
	}
	extraColumns, extraArgs, err := s.orgFieldInsert(org.TeamModel, org.ModelFieldValues(ctx, org.TeamModel))
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, s.bind(`INSERT INTO "team" ("id","name","organizationId","memberCount","createdAt","updatedAt"`+extraColumns+`) VALUES(?,?,?,0,?,?`+strings.Repeat(",?", len(extraArgs))+`)`),
		append([]any{t.ID, name, orgID, s.date(now), date}, extraArgs...)...)
	return &t, err
}
func (s *Store) UpdateTeam(ctx context.Context, a org.TeamActor, explicit, id string, name *string) (result *org.Team, err error) {
	err = s.withTeamActor(ctx, a, "", func(t teamTransaction) error {
		group, err := t.authorizeOrg(explicit, "team", "update", org.ErrTeamUpdate, org.ErrTeamUpdate)
		if err != nil {
			return err
		}
		result, err = s.findTeam(ctx, t.tx, group, id)
		if err != nil {
			return err
		}
		if name != nil {
			result.Name = *name
		}
		now := time.Now().UTC().Truncate(time.Millisecond)
		result.UpdatedAt = &now
		terms, args := s.orgFieldUpdate(org.TeamModel, org.ModelFieldValues(ctx, org.TeamModel))
		args = append(append([]any{result.Name, s.date(now)}, args...), id, group)
		_, err = t.tx.ExecContext(ctx, s.bind(`UPDATE "team" SET "name"=?,"updatedAt"=?`+terms+` WHERE "id"=? AND "organizationId"=?`), args...)
		return err
	})
	return
}
func (s *Store) RemoveTeam(ctx context.Context, a org.TeamActor, explicit, id string) error {
	return s.withTeamActor(ctx, a, "", func(t teamTransaction) error {
		group, err := t.authorizeOrg(explicit, "team", "delete", org.ErrTeamDeleteActive, org.ErrTeamDelete)
		if err != nil {
			return err
		}
		if t.activeTeam == id {
			return org.ErrTeamDeleteActive
		}
		if _, err = s.findTeam(ctx, t.tx, group, id); err != nil {
			return err
		}
		if err = s.checkLastTeam(ctx, t.tx, group); err != nil {
			return err
		}
		return s.deleteTeam(ctx, t.tx, group, id)
	})
}

// RemoveOrganizationTeam removes a team from trusted server code. The caller
// names the organization, and the final-team rule still applies.
func (s *Store) RemoveOrganizationTeam(ctx context.Context, organizationID, teamID string) error {
	_, err := s.trustedTeamRemoval(ctx, organizationID, teamID, false)
	return err
}

// PrepareOrganizationTeamRemoval checks a trusted removal without writing.
func (s *Store) PrepareOrganizationTeamRemoval(ctx context.Context, organizationID, teamID string) (org.TeamChange, error) {
	return s.trustedTeamRemoval(ctx, organizationID, teamID, true)
}

func (s *Store) trustedTeamRemoval(ctx context.Context, organizationID, teamID string, prepare bool) (org.TeamChange, error) {
	var scope org.TeamChange
	if organizationID == "" {
		return scope, org.ErrNoActiveOrg
	}
	err := s.withTeamTransaction(ctx, nil, "", func(t teamTransaction) error {
		if err := t.lockOrganization(ctx, t.tx, organizationID); err != nil {
			return err
		}
		team, err := s.findTeam(ctx, t.tx, organizationID, teamID)
		if err != nil {
			return err
		}
		if err = s.checkLastTeam(ctx, t.tx, organizationID); err != nil {
			return err
		}
		if prepare {
			scope, err = t.teamScope(organizationID, *team)
			return err
		}
		return s.deleteTeam(ctx, t.tx, organizationID, teamID)
	})
	return scope, err
}

// checkLastTeam refuses to remove an organization's final team unless allowed.
func (s *Store) checkLastTeam(ctx context.Context, tx *sql.Tx, group string) error {
	if s.teamOptions.AllowRemovingAllTeams {
		return nil
	}
	var count int
	if err := tx.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "team" WHERE "organizationId"=?`), group).Scan(&count); err != nil {
		return err
	}
	if count <= 1 {
		return org.ErrTeamLast
	}
	return nil
}

// deleteTeam removes a team, its memberships and selections, and drops it from
// pending invitations.
func (s *Store) deleteTeam(ctx context.Context, tx *sql.Tx, group, id string) error {
	if _, err := tx.ExecContext(ctx, s.bind(`DELETE FROM "teamMember" WHERE "teamId"=?`), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind(`UPDATE "session" SET "activeTeamId"=NULL WHERE "activeTeamId"=?`), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind(`DELETE FROM "team" WHERE "id"=? AND "organizationId"=?`), id, group); err != nil {
		return err
	}
	return s.pruneTeamInvitations(ctx, tx, group, id)
}
func (s *Store) pruneTeamInvitations(ctx context.Context, tx *sql.Tx, group, id string) error {
	rows, err := tx.QueryContext(ctx, s.bind(`SELECT "id","teamId" FROM "invitation" WHERE "organizationId"=? AND "status"='pending' AND "teamId" IS NOT NULL`), group)
	if err != nil {
		return err
	}
	updates := map[string]*string{}
	for rows.Next() {
		var invite, ids string
		if err = rows.Scan(&invite, &ids); err != nil {
			rows.Close()
			return err
		}
		parts := strings.Split(ids, ",")
		if !slices.Contains(parts, id) {
			continue
		}
		remaining := strings.Join(slices.DeleteFunc(parts, func(v string) bool { return v == id }), ",")
		if remaining == "" {
			updates[invite] = nil
		} else {
			updates[invite] = &remaining
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for invite, remaining := range updates {
		if _, err = tx.ExecContext(ctx, s.bind(`UPDATE "invitation" SET "teamId"=? WHERE "id"=?`), remaining, invite); err != nil {
			return err
		}
	}
	return nil
}
func (s *Store) listTeamsQuery(ctx context.Context, tx *sql.Tx, query string, limit int, args ...any) ([]org.Team, error) {
	query = `SELECT ` + teamFields + ` FROM "team" t ` + query + ` ORDER BY t."createdAt",t."id"`
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}
	rows, err := tx.QueryContext(ctx, s.bind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []org.Team{}
	for rows.Next() {
		v, err := scanTeam(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}
func (s *Store) ListTeams(ctx context.Context, a org.TeamActor, explicit string) (out []org.Team, err error) {
	err = s.withTeamActor(ctx, a, "", func(t teamTransaction) error {
		id, _, err := t.organizationMember(explicit, org.ErrTeamList)
		if err != nil {
			return err
		}
		out, err = s.listTeamsQuery(ctx, t.tx, ` WHERE t."organizationId"=?`, 0, id)
		return err
	})
	return
}
func (s *Store) ListUserTeams(ctx context.Context, a org.TeamActor, explicit, userID string) (out []org.Team, err error) {
	err = s.withTeamActor(ctx, a, "", func(t teamTransaction) error {
		target := userID
		if target == "" {
			target = a.UserID
		}
		query := ` WHERE EXISTS(SELECT 1 FROM "member" m WHERE m."organizationId"=t."organizationId" AND m."userId"=?)
			AND EXISTS(SELECT 1 FROM "teamMember" tm WHERE tm."teamId"=t."id" AND tm."userId"=?)`
		args := []any{target, target}
		if target != a.UserID || explicit != "" {
			id, actorRole, err := t.organizationMember(explicit, org.ErrTeamListOrg)
			if err != nil {
				return err
			}
			if target != a.UserID {
				if err := t.requireOrganizationAction(t.ctx, t.tx, id, actorRole, "member", "update", org.ErrTeamListUser); err != nil {
					return err
				}
			}
			_, err = t.memberRole(id, target)
			if errors.Is(err, sql.ErrNoRows) {
				return org.ErrTeamOrgMember
			}
			if err != nil {
				return err
			}
			query += ` AND t."organizationId"=?`
			args = append(args, id)
		}
		var listErr error
		out, listErr = s.listTeamsQuery(ctx, t.tx, query, 0, args...)
		return listErr
	})
	return
}
func (s *Store) SetActiveTeam(ctx context.Context, a org.TeamActor, id *string) (out *org.Team, err error) {
	err = s.withTeamActor(ctx, a, "", func(t teamTransaction) error {
		if id != nil {
			group, _, err := t.organizationMember("", org.ErrTeamSelect)
			if err != nil {
				return err
			}
			out, err = s.findTeam(ctx, t.tx, group, *id)
			if err != nil {
				return err
			}
			_, err = s.readTeamMember(ctx, t.tx, *id, a.UserID)
			if errors.Is(err, sql.ErrNoRows) {
				return org.ErrTeamSelect
			}
			if err != nil {
				return err
			}
		}
		_, err := t.tx.ExecContext(ctx, s.bind(`UPDATE "session" SET "activeTeamId"=? WHERE "id"=? AND "userId"=?`), id, a.SessionID, a.UserID)
		return err
	})
	return
}

const teamMemberFields = `tm."id",tm."teamId",tm."userId",tm."createdAt"`

func scanTeamMember(r rowScanner) (*org.TeamMember, error) {
	var v org.TeamMember
	err := r.Scan(&v.ID, &v.TeamID, &v.UserID, &v.CreatedAt)
	return &v, err
}
func (s *Store) readTeamMember(ctx context.Context, tx *sql.Tx, id, user string) (*org.TeamMember, error) {
	return scanTeamMember(tx.QueryRowContext(ctx, s.bind(`SELECT `+teamMemberFields+` FROM "teamMember" tm WHERE tm."teamId"=? AND tm."userId"=?`), id, user))
}
func (s *Store) ListTeamMembers(ctx context.Context, a org.TeamActor, teamID string) (out []org.TeamMember, err error) {
	err = s.withTeamActor(ctx, a, "", func(t teamTransaction) error {
		id := teamID
		if id == "" {
			id = t.activeTeam
		}
		if id == "" {
			return org.ErrNoActiveTeam
		}
		var group string
		err := t.tx.QueryRowContext(ctx, s.bind(`SELECT "organizationId" FROM "team" WHERE "id"=?`), id).Scan(&group)
		if errors.Is(err, sql.ErrNoRows) {
			return org.ErrTeamNotFound
		}
		if err != nil {
			return err
		}
		// A caller outside the team is refused with 403, as setting it
		// active is; another runtime answers 400 here.
		if _, _, err = t.organizationMember(group, org.ErrTeamSelect); err != nil {
			return err
		}
		if _, err = s.readTeamMember(ctx, t.tx, id, a.UserID); errors.Is(err, sql.ErrNoRows) {
			return org.ErrTeamSelect
		} else if err != nil {
			return err
		}
		rows, err := t.tx.QueryContext(ctx, s.bind(`SELECT `+teamMemberFields+` FROM "teamMember" tm WHERE tm."teamId"=? AND EXISTS (SELECT 1 FROM "member" m WHERE m."organizationId"=? AND m."userId"=tm."userId") ORDER BY tm."createdAt",tm."id"`), id, group)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = []org.TeamMember{}
		for rows.Next() {
			m, err := scanTeamMember(rows)
			if err != nil {
				return err
			}
			out = append(out, *m)
		}
		return rows.Err()
	})
	return
}

// Match the membership key for the JSON array [teamId,userId]. It stays internal.
func teamMembershipKey(id, user string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode([2]string{id, user})
	sum := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte{'\n'}))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// insertTeamMember adds user to the team once. With limit set, a new member
// must also fit the team's cap. The organization's first team skips the cap.
func (s *Store) insertTeamMember(ctx context.Context, tx *sql.Tx, organizationID, id, user string, limit bool, seats *teamSeats) (*org.TeamMember, error) {
	last, err := s.readTeamMember(ctx, tx, id, user)
	if err == nil {
		return last, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if limit {
		if err = s.checkTeamSeat(ctx, tx, organizationID, id, seats); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	m := org.TeamMember{ID: rand.Text(), TeamID: id, UserID: user, CreatedAt: &now}
	_, err = tx.ExecContext(ctx, s.bind(`INSERT INTO "teamMember" ("id","teamId","userId","createdAt","membershipKey") VALUES(?,?,?,?,?)`), m.ID, id, user, s.date(now), teamMembershipKey(id, user))
	if err != nil {
		return nil, err
	}
	return &m, s.updateTeamCount(ctx, tx, id)
}
func (s *Store) updateTeamCount(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, s.bind(`UPDATE "team" SET "memberCount"=(SELECT COUNT(*) FROM "teamMember" WHERE "teamId"=?) WHERE "id"=?`), id, id)
	return err
}

// authorizeMemberChange returns the team's organization after checking the
// caller's permission and the target's membership.
func (t teamTransaction) authorizeMemberChange(explicit, id, user, action string, denied *authn.APIError) (string, error) {
	group, err := t.authorizeOrg(explicit, "member", action, org.ErrTeamOrgMember, denied)
	if err != nil {
		return "", err
	}
	_, err = t.memberRole(group, user)
	if errors.Is(err, sql.ErrNoRows) {
		return "", org.ErrTeamOrgMember
	}
	if err != nil {
		return "", err
	}
	_, err = t.findTeam(t.ctx, t.tx, group, id)
	return group, err
}
func (s *Store) AddTeamMember(ctx context.Context, a org.TeamActor, explicit, id, user string) (out *org.TeamMember, err error) {
	seats := teamSeats{sessionID: a.SessionID, userID: a.UserID}
	err = s.withTeamSeats(ctx, &seats, func() error {
		return s.withTeamActor(ctx, a, user, func(t teamTransaction) error {
			group, err := t.authorizeMemberChange(explicit, id, user, "update", org.ErrTeamAdd)
			if err != nil {
				return err
			}
			out, err = s.insertTeamMember(ctx, t.tx, group, id, user, true, &seats)
			return err
		})
	})
	return
}
func (s *Store) RemoveTeamMember(ctx context.Context, a org.TeamActor, explicit, id, user string) error {
	return s.withTeamActor(ctx, a, user, func(t teamTransaction) error {
		if _, err := t.authorizeMemberChange(explicit, id, user, "delete", org.ErrTeamRemove); err != nil {
			return err
		}
		res, err := t.tx.ExecContext(ctx, s.bind(`DELETE FROM "teamMember" WHERE "teamId"=? AND "userId"=?`), id, user)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return org.ErrTeamMember
		}
		if _, err = t.tx.ExecContext(ctx, s.bind(`UPDATE "session" SET "activeTeamId"=NULL WHERE "activeTeamId"=? AND "userId"=?`), id, user); err != nil {
			return err
		}
		return s.updateTeamCount(ctx, t.tx, id)
	})
}

// A process without team routes can share a database that a team-aware process
// migrated after startup. Resolve optional fields in the mutation transaction.
func (s *Store) organizationTeamField(ctx context.Context, tx *sql.Tx, table, field string) (bool, error) {
	if s.teamOptions != nil {
		return true, nil
	}
	query := `SELECT EXISTS (SELECT 1 FROM pragma_table_info(?) WHERE name=?)`
	switch s.dialect {
	case "postgres":
		query = `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass(pg_catalog.quote_ident(?)) AND attname=? AND attnum>0 AND NOT attisdropped)`
	case "mysql":
		query = `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?)`
	}
	var exists bool
	err := tx.QueryRowContext(ctx, s.bind(query), table, field).Scan(&exists)
	return exists, err
}

func (s *Store) selectOrganizationAndTeam(ctx context.Context, tx *sql.Tx, session, user string, group, team *string) error {
	hasTeam, err := s.organizationTeamField(ctx, tx, "session", "activeTeamId")
	if err != nil {
		return err
	}
	exact := s.exactSQLValue("?")
	var selection string
	var args []any
	if hasTeam {
		if team == nil && group != nil {
			selection = `"activeTeamId"=CASE WHEN "activeOrganizationId"=` + exact + ` THEN "activeTeamId" ELSE NULL END, `
			args = append(args, *group)
		} else {
			selection = `"activeTeamId"=?, `
			args = append(args, team)
		}
	}
	args = append(args, group, session, user)
	_, err = tx.ExecContext(ctx, s.bind(`UPDATE "session" SET `+selection+`"activeOrganizationId"=? WHERE "id"=`+exact+` AND "userId"=`+exact), args...)
	return err
}
