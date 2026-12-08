package sqlstore

import (
	"errors"
	"sync"
	"testing"
	"time"

	auth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/electron"
	"github.com/Plain-Org/plain-auth/schema"
)

// Desktop codes are verification rows another runtime can read: one take
// spends every row under a code and returns the newest live value, even
// under concurrent takes; finishing a sign-in needs the issuing browser
// session to be live and owned by the account, which may not be banned.
func TestElectronCodesAndLogin(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ddl, err := schema.Generate(dialect, []string{"admin"})
			must(err)
			s, err := OpenWithSchema(ctx, dialect, organizationTestDSN(t, dialect), ddl)
			must(err)
			defer s.Close()
			now := time.Now().UTC().Truncate(time.Second)
			// Save, find and take a code once.
			must(s.SaveElectronCode(ctx, "code-1", `{"userId":"u"}`, now, now.Add(time.Minute)))
			var identifier, id string
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT "id","identifier" FROM "verification" WHERE "identifier"=?`), "electron:code-1").Scan(&id, &identifier))
			if id != electron.RecordID("code-1") {
				t.Fatal("the row ID is", id)
			}
			if found, value, _, err := s.FindElectronCode(ctx, "code-1", now); err != nil || found != id || value != `{"userId":"u"}` {
				t.Fatal("find answered", found, value, err)
			}
			if _, _, _, err := s.FindElectronCode(ctx, "CODE-1", now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("a code in another case was found", err)
			}
			if value, err := s.TakeElectronCode(ctx, "code-1", now); err != nil || value != `{"userId":"u"}` {
				t.Fatal("take answered", value, err)
			}
			if _, err := s.TakeElectronCode(ctx, "code-1", now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("a spent code was taken again", err)
			}
			// An expired code is removed and refused.
			must(s.SaveElectronCode(ctx, "old", "v", now.Add(-2*time.Minute), now.Add(-time.Minute)))
			if _, err := s.TakeElectronCode(ctx, "old", now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("an expired code was taken", err)
			}
			// Concurrent takes spend a code once.
			must(s.SaveElectronCode(ctx, "race", "won", now, now.Add(time.Minute)))
			var wg sync.WaitGroup
			var mu sync.Mutex
			wins := 0
			for range 8 {
				wg.Go(func() {
					if v, err := s.TakeElectronCode(ctx, "race", now); err == nil && v == "won" {
						mu.Lock()
						wins++
						mu.Unlock()
					}
				})
			}
			wg.Wait()
			if wins != 1 {
				t.Fatal("concurrent takes spent the code", wins, "times")
			}
			// Finishing a sign-in.
			user := testUser("desk-user")
			live := func(token string) auth.StoredSession {
				return auth.StoredSession{Session: auth.Session{ID: token + "-id", Token: token, UserID: user.ID, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)}}
			}
			browser := live("browser-token")
			must(s.CreateUser(ctx, user, "", &browser))
			app := live("app-token")
			if _, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("other-token"), app, now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("a code from another session finished", err)
			}
			if got, err := s.FinishElectronLogin(ctx, "someone-else", electron.SessionTokenHash("browser-token"), app, now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("another account's session finished", got, err)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "user" SET "banned"=? WHERE "id"=?`), true, user.ID)
			must(err)
			var api *auth.APIError
			if _, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("browser-token"), app, now); !errors.As(err, &api) || api.Code != "BANNED_USER" {
				t.Fatal("a banned account finished", err)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "user" SET "banned"=? WHERE "id"=?`), false, user.ID)
			must(err)
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "impersonatedBy"=? WHERE "token"=?`), "admin", "browser-token")
			must(err)
			if _, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("browser-token"), app, now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("an impersonated session handed the account over", err)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "impersonatedBy"=NULL WHERE "token"=?`), "browser-token")
			must(err)
			// An expired browser session hands nothing over.
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "expiresAt"=? WHERE "token"=?`), s.date(now.Add(-time.Minute)), "browser-token")
			must(err)
			if _, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("browser-token"), app, now); !errors.Is(err, auth.ErrNotFound) {
				t.Fatal("an expired browser session handed the account over", err)
			}
			_, err = s.db.ExecContext(ctx, s.bind(`UPDATE "session" SET "expiresAt"=? WHERE "token"=?`), s.date(now.Add(time.Hour)), "browser-token")
			must(err)
			got, err := s.FinishElectronLogin(ctx, user.ID, electron.SessionTokenHash("browser-token"), app, now)
			if err != nil || got.ID != user.ID {
				t.Fatal("a live browser session did not finish", got, err)
			}
			var stored int
			must(s.db.QueryRowContext(ctx, s.bind(`SELECT COUNT(*) FROM "session" WHERE "token"=?`), "app-token").Scan(&stored))
			if stored != 1 {
				t.Fatal("the app's session was not stored")
			}
		})
	}
}
