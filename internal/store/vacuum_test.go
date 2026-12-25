// Incremental auto-vacuum on new stores, migrated stores and after pruning.

package store

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pragmaInt(t *testing.T, s *DB, pragma string) int {
	t.Helper()
	var v int
	if err := s.db.QueryRow("PRAGMA " + pragma).Scan(&v); err != nil {
		t.Fatalf("PRAGMA %s: %v", pragma, err)
	}
	return v
}

// A VACUUM writes a copy of the database and a rollback journal of about
// its size (sqlite.org/lang_vacuum.html: "as much as twice the size of the
// original database file"), so the free-space check asks for both, and for
// 64 MiB more, as the README states.
func TestVacuumSpaceCoversCopyAndJournal(t *testing.T) {
	const size, want = 100 << 20, 276_824_064 // 200 MiB and 64 MiB
	if got := vacuumSpace(size); got != want {
		t.Fatalf("vacuumSpace(%d) = %d, want %d", size, got, want)
	}
}

func TestNewStoreUsesIncrementalVacuum(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "new.db")
	s, err := CreateStore(ctx, path, strings.Repeat("a", 32),
		Enrolment{Name: "admin", Secret: strings.Repeat("b", 64), Permissions: PermAll, ExpiresAt: now.Add(time.Hour)},
		TransitionRecord{ID: "install-1", Kind: "operator.install", Actor: "op", Target: "admin", Digest: "d"},
		now)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := pragmaInt(t, s, "auto_vacuum"); got != 2 {
		t.Fatalf("PRAGMA auto_vacuum = %d, want 2 (INCREMENTAL)", got)
	}
}

func TestMigrateConvertsAutoVacuum(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "old.db")
	if err := CreatePrivate(path); err != nil {
		t.Fatal(err)
	}
	db, err := Connect(t.Context(), path, "WAL")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	prev := DatabaseVersion - 1
	if err := ApplyMigrations(ctx, tx, 0, prev); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO deployment (id, installation, mode, high_water) VALUES (1, ?, ?, ?)`, strings.Repeat("c", 32), ModeBootstrap, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO base (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var before int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != 0 {
		t.Fatalf("seeded auto_vacuum = %d, want 0", before)
	}
	db.Close()

	s, from, err := OpenForMigration(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if from != prev {
		t.Fatalf("from = %d, want %d", from, prev)
	}
	if err := s.Migrate(ctx, from, TransitionRecord{ID: "mig-1", Kind: "operator.migrate", Actor: "op", Target: "v", Digest: "d"}, now); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if got := pragmaInt(t, s, "user_version"); got != DatabaseVersion {
		t.Fatalf("PRAGMA user_version = %d, want %d", got, DatabaseVersion)
	}
	if got := pragmaInt(t, s, "auto_vacuum"); got != 2 {
		t.Fatalf("PRAGMA auto_vacuum after migrate = %d, want 2 (INCREMENTAL)", got)
	}
}

// seedHistory makes a database at path with total published revisions of about
// 4 KB, each with its audited transition, the last one confirmed.
func seedHistory(t *testing.T, path string, total int, now time.Time) (*DB, []byte) {
	t.Helper()
	ctx := t.Context()
	s, err := CreateStore(ctx, path, strings.Repeat("d", 32),
		Enrolment{Name: "admin", Secret: strings.Repeat("e", 64), Permissions: PermAll, ExpiresAt: now.Add(time.Hour)},
		TransitionRecord{ID: "install-1", Kind: "operator.install", Actor: "op", Target: "admin", Digest: "d"},
		now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	doc := []byte(`{"pad":"` + strings.Repeat("x", 4000) + `"}`)
	checksum := DocumentChecksum(doc)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= total; i++ {
		ts := now.Add(time.Duration(i) * time.Millisecond).UnixMilli()
		if _, err := tx.ExecContext(ctx, `INSERT INTO revision (id, origin, document, checksum, actor, created_at) VALUES (?, 'publish', ?, ?, 'admin', ?)`, i, doc, checksum, ts); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, result_revision, committed_at, audited_at) VALUES (?, 'policy.publish', 'admin', 't', 'd', 'committed', '', ?, ?, ?)`, fmt.Sprintf("t-%d", i), i, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE base SET confirmed = ? WHERE id = 1`, total); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE deployment SET mode = ? WHERE id = 1`, ModeNormal); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	return s, doc
}

func TestPruneReturnsPages(t *testing.T) {
	t.Parallel()
	ctx, now := t.Context(), time.Now().UTC()
	path := filepath.Join(t.TempDir(), "prune.db")
	s, doc := seedHistory(t, path, 2000, now)
	infoBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	commitTime := now.Add(time.Minute)
	_, err = s.CommitRevision(ctx,
		TransitionRecord{ID: "t-prune", Kind: "policy.publish", Actor: "admin", Target: "t", Digest: "d"},
		RevisionChange{Origin: "publish", Document: doc, Actor: "admin", Mode: ModeNormal, Keep: 100},
		commitTime)
	if err != nil {
		t.Fatalf("CommitRevision: %v", err)
	}

	infoAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if infoAfter.Size() >= infoBefore.Size() {
		t.Fatalf("database did not shrink after pruning: before=%d after=%d", infoBefore.Size(), infoAfter.Size())
	}
}

// After a much lower limit each commit deletes a bounded part of the surplus,
// oldest first, until the limit holds.
func TestLowerLimitPrunesInParts(t *testing.T) {
	t.Parallel()
	const keep, surplus = 100, 2*maxPruned + 7
	ctx, now := t.Context(), time.Now().UTC()
	s, doc := seedHistory(t, filepath.Join(t.TempDir(), "limit.db"), keep+surplus, now)
	for i, want := range []int{keep + surplus + 1 - maxPruned, keep + surplus + 2 - 2*maxPruned, keep, keep} {
		at := now.Add(time.Duration(i+1) * time.Minute)
		if _, err := s.CommitRevision(ctx,
			TransitionRecord{ID: fmt.Sprintf("t-limit-%d", i), Kind: "policy.publish", Actor: "admin", Target: "t", Digest: "d"},
			RevisionChange{Origin: "publish", Document: doc, Actor: "admin", Mode: ModeNormal, Keep: keep}, at); err != nil {
			t.Fatal(err)
		}
		var held, newest, oldest int
		if err := s.db.QueryRowContext(ctx, "SELECT count(*), max(id), min(id) FROM revision").Scan(&held, &newest, &oldest); err != nil {
			t.Fatal(err)
		}
		if held != want || newest-oldest+1 != held {
			t.Errorf("after commit %d: %d revisions from %d to %d, want the newest %d", i+1, held, oldest, newest, want)
		}
	}
}

// One change deletes at most maxPruned old control transitions.
func TestPruneControlsInParts(t *testing.T) {
	t.Parallel()
	const keep, changes = 3, maxPruned + 13
	ctx, now := t.Context(), time.Now().UTC()
	s, _ := seedHistory(t, filepath.Join(t.TempDir(), "controls.db"), 1, now)
	for i := range changes {
		id := fmt.Sprintf("t-block-%d", i)
		if err := s.CommitControl(ctx, TransitionRecord{ID: id, Kind: "account.block", Actor: "admin", Target: "t", Digest: "d"}, []byte("{}"), nil, now); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkAudited(ctx, id, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int{changes - maxPruned, keep, keep} {
		if err := s.PruneControls(ctx, keep); err != nil {
			t.Fatal(err)
		}
		var held int
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM transition WHERE kind = 'account.block'").Scan(&held); err != nil {
			t.Fatal(err)
		}
		if held != want {
			t.Errorf("%d control transitions left, want %d", held, want)
		}
	}
}

// An install that fails inside its transaction leaves no file, so it can be
// run again.
func TestFailedInstallLeavesNoFile(t *testing.T) {
	t.Parallel()
	path, now := filepath.Join(t.TempDir(), "gateway.db"), time.Now().UTC()
	install := func(permissions Permission) error {
		s, err := CreateStore(t.Context(), path, strings.Repeat("d", 32),
			Enrolment{Name: "admin", Secret: strings.Repeat("e", 64), Permissions: permissions, ExpiresAt: now.Add(time.Hour)},
			TransitionRecord{ID: "install-1", Kind: "operator.install", Actor: "op", Target: "admin", Digest: "d"}, now)
		if err != nil {
			return err
		}
		return s.Close()
	}
	if err := install(0); err == nil {
		t.Fatal("an administrator without a permission was accepted")
	}
	if err := install(PermAll); err != nil {
		t.Fatalf("the next install: %v", err)
	}
}
