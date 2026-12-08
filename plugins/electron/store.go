package electron

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"

	plainauth "github.com/Plain-Org/plain-auth"
)

// Store keeps authorization codes as verification rows whose identifier is
// "electron:" followed by the code. adapters/sqlstore implements it.
type Store interface {
	// SaveElectronCode stores value under code until expires, in a row whose
	// ID is RecordID(code).
	SaveElectronCode(ctx context.Context, code, value string, now, expires time.Time) error
	// TakeElectronCode deletes every row stored under code, compared byte for
	// byte, and returns the value of the newest one if it is live at now.
	// None, an expired one, or one another call took first is
	// plainauth.ErrNotFound.
	TakeElectronCode(ctx context.Context, code string, now time.Time) (string, error)
	// FinishElectronLogin stores s and returns the user, in one transaction
	// with the checks that a session of userID whose token's SessionTokenHash
	// is source is live at now and that the account may sign in. No such
	// session, an impersonated one where the admin schema is installed, or a
	// missing account is plainauth.ErrNotFound; a banned account is the
	// store's ban error.
	FinishElectronLogin(ctx context.Context, userID, source string, s plainauth.StoredSession, now time.Time) (plainauth.User, error)
}

// CodeFinder reads a code without spending it, for verification delete
// hooks: the row ID, value and expiry of the row TakeElectronCode would
// return at now, or plainauth.ErrNotFound. New requires it when
// verification delete hooks are set.
type CodeFinder interface {
	FindElectronCode(ctx context.Context, code string, now time.Time) (id, value string, expiresAt time.Time, err error)
}

// RecordID is the verification row ID of code: the first 36 hex digits of
// the SHA-256 of "electron:" and the code. Verification hooks name the row
// by it.
func RecordID(code string) string {
	sum := sha256.Sum256([]byte("electron:" + code))
	return hex.EncodeToString(sum[:])[:36]
}

// SessionTokenHash is the digest a code keeps of the session that issued
// it: the SHA-256 of the token as unpadded base64url, as another runtime
// keeps it.
func SessionTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
