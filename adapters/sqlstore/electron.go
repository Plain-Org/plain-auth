package sqlstore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/electron"
)

var (
	_ electron.Store      = (*Store)(nil)
	_ electron.CodeFinder = (*Store)(nil)
)

// SaveElectronCode stores a desktop app's authorization code as a
// verification row, in another runtime's format.
func (s *Store) SaveElectronCode(ctx context.Context, code, value string, now, expires time.Time) error {
	s.sweepCodes(ctx, now)
	_, err := s.db.ExecContext(ctx, s.bind(`INSERT INTO "verification" ("id","identifier","value","expiresAt","createdAt","updatedAt") VALUES (?,?,?,?,?,?)`),
		electron.RecordID(code), "electron:"+code, value, s.date(expires), s.date(now), s.date(now))
	return err
}

// readElectronCode reads the newest row stored under code, compared byte for
// byte; lock reads it for update inside tx.
func (s *Store) readElectronCode(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, code string, lock bool) (id, value string, expires time.Time, err error) {
	want := "electron:" + code
	// The exact match is on the value, so MySQL still uses the identifier
	// index and locks only this code's rows.
	query := `SELECT "id","identifier","value","expiresAt" FROM "verification" WHERE "identifier"=` + s.exactSQLValue("?") + ` ORDER BY "createdAt" DESC,"id" DESC`
	if lock {
		query = s.readForUpdate(query)
	} else {
		query = s.bind(query)
	}
	rows, err := q.QueryContext(ctx, query, want)
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var identifier string
		if err := rows.Scan(&id, &identifier, &value, &expires); err != nil {
			return "", "", time.Time{}, err
		}
		if identifier == want {
			return id, value, expires, rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return "", "", time.Time{}, err
	}
	return "", "", time.Time{}, auth.ErrNotFound
}

// FindElectronCode reads the code TakeElectronCode would spend, without
// spending it.
func (s *Store) FindElectronCode(ctx context.Context, code string, now time.Time) (string, string, time.Time, error) {
	id, value, expires, err := s.readElectronCode(ctx, s.db, code, false)
	if err == nil && !expires.After(now) {
		err = auth.ErrNotFound
	}
	return id, value, expires, err
}

// TakeElectronCode spends a code: every row under it is deleted, and the
// newest one's value is returned while it is live.
func (s *Store) TakeElectronCode(ctx context.Context, code string, now time.Time) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	_, value, expires, err := s.readElectronCode(ctx, tx, code, true)
	if err != nil {
		return "", err
	}
	res, err := tx.ExecContext(ctx, s.bind(`DELETE FROM "verification" WHERE "identifier"=`+s.exactSQLValue("?")), "electron:"+code)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil {
		return "", err
	} else if n == 0 {
		return "", auth.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	if !expires.After(now) {
		return "", auth.ErrNotFound
	}
	return value, nil
}

// FinishElectronLogin stores the app's session once the browser session
// that issued the code is still live and the account may sign in, in one
// transaction.
func (s *Store) FinishElectronLogin(ctx context.Context, userID, source string, session auth.StoredSession, now time.Time) (auth.User, error) {
	var user auth.User
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return user, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, s.bind(`SELECT "token" FROM "session" WHERE "userId"=`+s.exactSQLValue("?")+` AND "expiresAt">?`), userID, s.date(now))
	if err != nil {
		return user, err
	}
	var token string
	for rows.Next() {
		var candidate string
		if err := rows.Scan(&candidate); err != nil {
			rows.Close()
			return user, err
		}
		if subtle.ConstantTimeCompare([]byte(electron.SessionTokenHash(candidate)), []byte(source)) == 1 {
			token = candidate
		}
	}
	if err := rows.Close(); err != nil {
		return user, err
	}
	if err := rows.Err(); err != nil {
		return user, err
	}
	if token == "" {
		return user, auth.ErrNotFound
	}
	if err := s.lockActiveAccount(ctx, tx, userID, token, now); err != nil {
		return user, err
	}
	if err := s.insertSession(ctx, tx, session); err != nil {
		return user, err
	}
	err = tx.QueryRowContext(ctx, s.bind(`SELECT `+userColumns+` FROM "user" u WHERE u."id"=?`), userID).Scan(userFields(&user)...)
	if errors.Is(err, sql.ErrNoRows) {
		return user, auth.ErrNotFound
	}
	if err != nil {
		return user, err
	}
	return user, tx.Commit()
}
