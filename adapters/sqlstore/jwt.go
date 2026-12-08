package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	auth "github.com/Plain-Org/plain-auth"
)

var _ auth.JWTStore = (*Store)(nil)

// CheckJWKS validates the selected optional schema before serving requests.
func (s *Store) CheckJWKS() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, s.bind(`SELECT k."id",k."publicKey",k."privateKey",k."createdAt",k."expiresAt",k."alg",k."crv" FROM "jwks" k WHERE 1=0`))
	if err != nil {
		return errors.New("jwt: install the jwt schema profile before enabling the plugin")
	}
	return rows.Close()
}

func (s *Store) PublicJWTKeys(ctx context.Context, cutoff time.Time) ([]auth.PublicJWTKey, error) {
	rows, err := s.db.QueryContext(ctx, s.bind(`SELECT "id","publicKey","alg","crv","createdAt","expiresAt" FROM "jwks" WHERE "expiresAt" IS NULL OR "expiresAt">? ORDER BY "createdAt","id"`), s.date(cutoff))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []auth.PublicJWTKey{}
	for rows.Next() {
		var row auth.PublicJWTKey
		var alg, curve sql.NullString
		if err = rows.Scan(&row.ID, &row.PublicKey, &alg, &curve, &row.CreatedAt, &row.ExpiresAt); err != nil {
			return nil, err
		}
		row.Algorithm, row.Curve = alg.String, curve.String
		out = append(out, row)
	}
	return out, rows.Err()
}

// readSigningKey returns the newest live key that records alg. A row without
// an algorithm, which another runtime counts as its primary algorithm, is
// never chosen here, since it does not record that its key fits alg; and
// no key of another algorithm stands in for a missing one, so tokens carry
// the algorithm discovery advertises (safety).
func (s *Store) readSigningKey(ctx context.Context, db rowQuerier, alg string, now time.Time) (auth.StoredJWTKey, error) {
	var row auth.StoredJWTKey
	var curve sql.NullString
	err := db.QueryRowContext(ctx, s.bind(`SELECT "id","publicKey","privateKey","crv","createdAt","expiresAt" FROM "jwks" WHERE "alg"=? AND ("expiresAt" IS NULL OR "expiresAt">?) ORDER BY "createdAt" DESC,"id" DESC LIMIT 1`), alg, s.date(now)).Scan(&row.ID, &row.PublicKey, &row.EncryptedPrivateKey, &curve, &row.CreatedAt, &row.ExpiresAt)
	row.Algorithm, row.Curve = alg, curve.String
	return row, err
}

// ActiveJWTKey serializes only bootstrap and rotation. The common signing
// path reads an existing live key on any pooled connection.
func (s *Store) ActiveJWTKey(ctx context.Context, alg string, now time.Time, generate func() (auth.StoredJWTKey, error)) (auth.StoredJWTKey, error) {
	row, err := s.readSigningKey(ctx, s.db, alg, now)
	if !errors.Is(err, sql.ErrNoRows) {
		return row, err
	}
	const lockName = "CONCAT('authn/jwks/',MD5(DATABASE()))"
	tx, end, err := s.beginTransactionWithMySQLLock(ctx, nil, lockName, 15, errors.New("jwt: signing key lock unavailable"))
	if err != nil {
		return row, err
	}
	defer end.rollback()
	// SQLite begins an immediate transaction. PostgreSQL locks only during
	// cold key generation, including an initially empty key table.
	if s.dialect == "postgres" {
		if _, err = tx.ExecContext(ctx, `LOCK TABLE "jwks" IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return row, err
		}
	}
	row, err = s.readSigningKey(ctx, tx, alg, now)
	if err == nil {
		return row, end.commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return row, err
	}
	row, err = generate()
	if err != nil {
		return row, err
	}
	if err = s.insertJWTKey(ctx, tx, row); err != nil {
		return row, err
	}
	return row, end.commit()
}

var _ auth.JWTKeyCreator = (*Store)(nil)

// CreateJWTKey stores a new signing key even while another is live. Its
// creation time moves past the newest key for its algorithm, so a key made
// in the same millisecond cannot outrank it, and the new key signs next.
func (s *Store) CreateJWTKey(ctx context.Context, row auth.StoredJWTKey) (auth.StoredJWTKey, error) {
	var newest time.Time
	err := s.db.QueryRowContext(ctx, s.bind(`SELECT "createdAt" FROM "jwks" WHERE "alg"=? ORDER BY "createdAt" DESC LIMIT 1`), row.Algorithm).Scan(&newest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return row, err
	}
	if err == nil && !row.CreatedAt.After(newest) {
		row.CreatedAt = newest.Add(time.Millisecond)
	}
	return row, s.insertJWTKey(ctx, s.db, row)
}

func (s *Store) insertJWTKey(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, row auth.StoredJWTKey) error {
	var expires any
	if row.ExpiresAt != nil {
		expires = s.date(*row.ExpiresAt)
	}
	_, err := db.ExecContext(ctx, s.bind(`INSERT INTO "jwks" ("id","publicKey","privateKey","alg","crv","createdAt","expiresAt") VALUES (?,?,?,?,?,?,?)`), row.ID, row.PublicKey, row.EncryptedPrivateKey, row.Algorithm, row.Curve, s.date(row.CreatedAt), expires)
	return err
}

// JWTKeyByID resolves an explicit signing key and never generates a replacement.
func (s *Store) JWTKeyByID(ctx context.Context, id string) (auth.StoredJWTKey, error) {
	var row auth.StoredJWTKey
	var alg, curve sql.NullString
	err := s.db.QueryRowContext(ctx, s.bind(`SELECT "id","publicKey","privateKey","alg","crv","createdAt","expiresAt" FROM "jwks" WHERE "id"=?`), id).Scan(&row.ID, &row.PublicKey, &row.EncryptedPrivateKey, &alg, &curve, &row.CreatedAt, &row.ExpiresAt)
	row.Algorithm, row.Curve = alg.String, curve.String
	return row, err
}
