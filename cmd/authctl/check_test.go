package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCheckSchemaCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	dsn := filepath.Join(t.TempDir(), "auth.db")
	t.Setenv("AUTH_DSN", dsn)
	check := []string{"check", "schema", "--dialect", "sqlite", "--json"}
	err := run(t.Context(), check, &stdout, &stderr)
	if err == nil || failureCode(check, err) != 2 || strings.Contains(err.Error(), dsn) {
		t.Fatal("unexpected database failure output", err)
	}
	if _, err := os.Stat(dsn); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("check created a missing database", err)
	}
	if err := run(t.Context(), []string{"migrate", "--dialect", "sqlite"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run(t.Context(), check, &stdout, &stderr); err != nil || stdout.String() != "[]\n" {
		t.Fatal("invalid success report", err, stdout.String())
	}
	stdout.Reset()
	args := []string{"check", "--dialect", "sqlite", "--plugins", "last-login-method"}
	err = run(t.Context(), args, &stdout, &stderr)
	if !errors.Is(err, errSchemaMismatch) || failureCode(args, err) != 1 || !strings.Contains(stdout.String(), "missing-column user.lastLoginMethod") {
		t.Fatal("invalid mismatch report", err, stdout.String())
	}
}

// Exercise main's real stdout, stderr and exit status in a separate process.
func TestCheckSchemaProcess(t *testing.T) {
	if os.Getenv("AUTHCTL_CHECK_TEST_CHILD") == "1" {
		separator := slices.Index(os.Args, "--")
		os.Args = append([]string{"authctl"}, os.Args[separator+1:]...)
		main()
		os.Exit(0)
	}
	const secret = "check-private-marker"
	dsn := filepath.Join(t.TempDir(), secret+" #1?%.sqlite")
	command := func(target string, wantCode int, args ...string) (string, string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"-test.run=^TestCheckSchemaProcess$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "AUTHCTL_CHECK_TEST_CHILD=1", "AUTH_DSN="+target, "GORACE=atexit_sleep_ms=0")
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err := cmd.Run()
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatal(err)
			}
		}
		if strings.Contains(out.String()+stderr.String(), secret) {
			t.Fatal("process output exposed a connection detail")
		}
		if code := cmd.ProcessState.ExitCode(); code != wantCode {
			t.Fatalf("expected status %d, got %d: %s %s", wantCode, code, out.String(), stderr.String())
		}
		return out.String(), stderr.String()
	}
	for _, tc := range []struct{ dialect, target string }{
		{"sqlite", dsn},
		{"sqlite", ":memory:"},
		{"postgres", "postgres://user:" + secret + "@%zz/db"},
		{"mysql", secret + "@invalid-network()/test"},
	} {
		out, stderr := command(tc.target, 2, "check", "schema", "--dialect", tc.dialect, "--json")
		if out != "" || stderr == "" {
			t.Fatal("unreadable target did not produce an isolated diagnostic")
		}
	}
	if _, err := os.Stat(dsn); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("inspection changed the missing SQLite file", err)
	}
	command(dsn, 2, "check", "--dialect", "sqlite", "--plugins", "unknown")
	command("", 2, "check", "--dialect", "sqlite")
	command(dsn, 2, "check", "--dialect", "sqlite", "unexpected")
	command(dsn, 0, "check", "schema", "--help")
	command(dsn, 0, "migrate", "--dialect", "sqlite")
	out, stderr := command(dsn, 0, "check", "schema", "--dialect", "sqlite", "--json")
	if out != "[]\n" || stderr != "" {
		t.Fatalf("successful JSON check: %q, %q", out, stderr)
	}
	out, stderr = command(dsn, 1, "check", "--dialect", "sqlite", "--plugins", "last-login-method", "--json")
	if out != "[{\"kind\":\"missing-column\",\"table\":\"user\",\"column\":\"lastLoginMethod\"}]\n" || stderr == "" {
		t.Fatalf("drift JSON check: %q, %q", out, stderr)
	}
	command(dsn, 0, "migrate", "--dialect", "sqlite", "--plugins", "last-login-method")
	out, stderr = command(dsn, 0, "check", "--dialect", "sqlite", "--plugins", "last-login-method")
	if out != "Schema check passed.\n" || stderr != "" {
		t.Fatalf("successful text check: %q, %q", out, stderr)
	}
}

// migrate lists the tables and columns it adds before applying them, and
// says when there is nothing to add.
func TestMigrateListsChanges(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "auth.db")
	t.Setenv("AUTH_DSN", dsn)
	migrate := func(args ...string) string {
		t.Helper()
		var stdout bytes.Buffer
		if err := run(t.Context(), append([]string{"migrate", "--dialect", "sqlite"}, args...), &stdout, io.Discard); err != nil {
			t.Fatal(err)
		}
		return stdout.String()
	}
	fresh := migrate()
	if !strings.HasPrefix(fresh, "The migration will add:\n") || !strings.Contains(fresh, "\n-> id, name, email, emailVerified, image, createdAt, updatedAt fields on user table.\n") || !strings.Contains(fresh, " fields on session table.\n") || !strings.HasSuffix(fresh, "Applied auth schema (sqlite).\n") {
		t.Fatalf("a fresh migration printed %q", fresh)
	}
	if again := migrate(); again != "No tables or columns to add.\nApplied auth schema (sqlite).\n" {
		t.Fatalf("a second migration printed %q", again)
	}
	if added := migrate("--plugins", "last-login-method"); !strings.Contains(added, "-> lastLoginMethod fields on user table.\n") {
		t.Fatalf("adding a plugin column printed %q", added)
	}
	// A new database under the sqlite3 alias lists every table, with the
	// configured additional fields of the tables it creates.
	fields := filepath.Join(t.TempDir(), "user-fields.json")
	if err := os.WriteFile(fields, []byte(`{"birthday":{"type":"string"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTH_DSN", filepath.Join(t.TempDir(), "fresh.db"))
	var stdout bytes.Buffer
	if err := run(t.Context(), []string{"migrate", "--dialect", "sqlite3", "--user-fields", fields}, &stdout, io.Discard); err != nil {
		t.Fatal(err)
	}
	if out := stdout.String(); !strings.Contains(out, "-> id, name, email, emailVerified, image, createdAt, updatedAt, birthday fields on user table.\n") {
		t.Fatalf("a fresh sqlite3 migration with a user field printed %q", out)
	}
}
