// Operator audit records for mutations that fail after writing their intent.

package operator

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"modernc.org/sqlite"
)

func TestOperatorAuditsFailedMutation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		command string
		target  string
		prefix  string
	}{
		{"install", "root", "operator:install:"},
		{"enrol", "root", "operator:enrol:"},
		{"disable", "root", "operator:disable:"},
		{"migrate", fmt.Sprintf("schema version %d", store.DatabaseVersion), "operator:migrate:"},
		{"recover-clock", store.ResetTarget, "operator-clock-reset:"},
	} {
		t.Run(test.command, func(t *testing.T) {
			o := testOperator(t)
			prepareMutation(t, o.config.Database, test.command)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			o.ctx = ctx
			// The signer is loaded after the command's preflight reads. Cancel
			// here so its database write fails while its audit log still works.
			o.config.Signer = func() (audit.Signer, error) {
				cancel()
				return nil, nil
			}
			flags := map[string]string{"admin": "root", "permissions": "read"}
			var code int
			var err error
			switch test.command {
			case "install":
				code, err = runInstall(o, flags)
			case "enrol":
				code, err = runEnrol(o, flags)
			case "disable":
				code, err = runDisable(o, flags)
			case "migrate":
				code, err = runMigrate(o)
			case "recover-clock":
				code, err = runRecoverClock(o)
			}
			if code != 1 || err == nil || !errors.Is(err, context.Canceled) {
				t.Fatalf("got exit %d and error %v, want a canceled mutation", code, err)
			}
			assertFailed(t, o, test.prefix, test.target)
		})
	}
}

func testOperator(t *testing.T) *operatorContext {
	t.Helper()
	dir := t.TempDir()
	o := &operatorContext{
		ctx:   t.Context(),
		actor: "operator:test",
		config: Config{
			Database:      filepath.Join(dir, "live.db"),
			AuditLog:      filepath.Join(dir, "audit.log"),
			AuditMaxBytes: 1 << 20,
			AuditMaxFiles: 2,
			AuditAppend:   true,
			AuditTimeout:  5 * time.Second,
			Signer:        func() (audit.Signer, error) { return nil, nil },
		},
	}
	t.Cleanup(o.close)
	return o
}

func prepareMutation(t *testing.T, path, command string) {
	t.Helper()
	switch command {
	case "install":
		return
	case "migrate":
		if err := store.CreatePrivate(path); err != nil {
			t.Fatal(err)
		}
		db := openFixture(t, path)
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
				t.Error(err)
			}
		})
		if err := store.ApplyMigrations(t.Context(), tx, 0, store.DatabaseVersion-1); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	default:
		installDatabase(t, path)
	}
	switch command {
	case "disable":
		execFixture(t, path, `INSERT INTO administrator VALUES ('root', 1, '$argon2id$fixture', 'active', 1, 0)`)
	case "recover-clock":
		execFixture(t, path, `UPDATE deployment SET high_water = ?`, time.Now().Add(time.Hour).UnixMilli())
	}
}

func openFixture(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", store.DatabaseURI(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func execFixture(t *testing.T, path, query string, args ...any) {
	t.Helper()
	db := openFixture(t, path)
	_, err := db.Exec(query, args...)
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
}

func installDatabase(t *testing.T, path string) {
	t.Helper()
	now := time.Now()
	first := store.Enrolment{Name: "root", Secret: strings.Repeat("0", 64), Permissions: store.PermAll, ExpiresAt: now.Add(time.Hour)}
	install := store.TransitionRecord{ID: "fixture-install", Kind: "operator.install", Actor: "operator:test", Target: "root", Digest: "fixture"}
	db, err := store.CreateStore(t.Context(), path, strings.Repeat("a", 32), first, install, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertFailed(t *testing.T, o *operatorContext, prefix, target string) {
	t.Helper()
	// Read before closing so the command must acknowledge its own audit writes.
	data, err := os.ReadFile(o.config.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	for line := range bytes.SplitSeq(bytes.TrimSpace(data), []byte{'\n'}) {
		var event audit.Event
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(event.Transition, prefix) {
			events = append(events, event)
		}
	}
	if len(events) != 2 || events[0].Kind != audit.TransitionIntent || events[1].Kind != audit.TransitionFailed {
		var kinds []string
		for _, event := range events {
			kinds = append(kinds, event.Kind)
		}
		t.Fatalf("audit outcomes %v, want intent followed by failure", kinds)
	}
	if failed := events[1]; failed.Transition != events[0].Transition || failed.Reason != "STORE_ERROR" || failed.Target != target {
		t.Fatalf("failure for %q, target %q, reason %q", failed.Transition, failed.Target, failed.Reason)
	}
}

// Serial: the SQLite driver connection hook is process-wide.
func TestRestoreAbortsBeforeCutoverWhenCanceled(t *testing.T) {
	o := testOperator(t)
	flags := restoreFixture(t, o)
	before, _, _, err := fileDigest(o.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o.ctx = ctx
	prefix := store.DatabaseURI(o.config.Database + restoreSuffix)
	sqlite.RegisterConnectionHook(func(conn sqlite.ExecQuerierContext, dsn string) error {
		if !strings.HasPrefix(dsn, prefix) {
			return nil
		}
		hooks, ok := conn.(sqlite.HookRegisterer)
		if !ok {
			return errors.New("sqlite hook registration unavailable")
		}
		written := false
		hooks.RegisterPreUpdateHook(func(sqlite.SQLitePreUpdateData) { written = true })
		hooks.RegisterCommitHook(func() int32 {
			if written {
				cancel()
			}
			return 0
		})
		return nil
	})
	if code, err := runRestore(o, flags); code != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cutover cancel: exit %d, %v", code, err)
	}
	if digest, _, _, err := fileDigest(o.config.Database); err != nil || digest != before {
		t.Fatalf("live database changed: %v", err)
	}
}

func TestOperatorFinishesAuditReceiptAfterPostCommitCancel(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"install", "enrol", "disable", "migrate", "recover-clock", "restore"} {
		t.Run(command, func(t *testing.T) {
			o := testOperator(t)
			var flags map[string]string
			if command == "restore" {
				flags = restoreFixture(t, o)
				o.config.AuditLog = filepath.Join(filepath.Dir(o.config.Database), "restore-audit.log")
			} else {
				prepareMutation(t, o.config.Database, command)
				flags = map[string]string{"admin": "root", "permissions": "read"}
			}
			// One intent event fits in the active file; the committed event
			// rotates the log and signs a checkpoint right before MarkAudited.
			o.config.AuditMaxBytes = 256
			o.config.AuditMaxFiles = 4
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			o.ctx = ctx
			o.config.Signer = func() (audit.Signer, error) {
				return func([]byte) (string, []byte, error) {
					cancel()
					return "k1", make([]byte, 64), nil
				}, nil
			}
			var code int
			var err error
			switch command {
			case "install":
				code, err = runInstall(o, flags)
			case "enrol":
				code, err = runEnrol(o, flags)
			case "disable":
				code, err = runDisable(o, flags)
			case "migrate":
				code, err = runMigrate(o)
			case "recover-clock":
				code, err = runRecoverClock(o)
			case "restore":
				code, err = runRestore(o, flags)
			}
			if code != 0 || err != nil {
				t.Fatalf("post-commit cancel failed committed %s: exit %d, err %v", command, code, err)
			}
			if ctx.Err() == nil {
				t.Fatalf("expected post-commit checkpoint to cancel context during %s", command)
			}
			st, err := store.OpenStore(t.Context(), o.config.Database)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			unaudited, err := st.Unaudited(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range unaudited {
				if id != "fixture-install" {
					t.Fatalf("transition %q remained unaudited after %s", id, command)
				}
			}
		})
	}
}
