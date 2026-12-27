// History retention tests exercise audit-dependent records and control commit order.

package store_test

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

const pruningPolicy = `{"schema_version":4,"profile":"core"}`

func TestPruneRevisionKeepsUnauditedLifecycle(t *testing.T) {
	for _, pending := range []string{"creation", "resolution"} {
		t.Run(pending, func(t *testing.T) {
			st := open(t)
			ctx := t.Context()
			start := time.Now()
			candidate := resolvedActivation(t, st, start)
			resolvedOverride(t, st, 1, start.Add(2*time.Second))

			audited := "resolution"
			if pending == "resolution" {
				audited = "creation"
			}
			mark := func(stage string) {
				for _, lifecycle := range []string{"activation", "override"} {
					if err := st.MarkAudited(ctx, lifecycle+":"+stage, start.Add(3*time.Minute)); err != nil {
						t.Fatal(err)
					}
				}
			}
			check := func(want bool) {
				a, found, err := st.Activation(ctx, store.ByCandidate, candidate)
				if err != nil || found != want || (found && a.Disposition != store.DispositionRolledBack) {
					t.Errorf("resolved activation found = %t, want %t (disposition %q, error %v)", found, want, a.Disposition, err)
				}
				o, found, err := st.OverrideOf(ctx, "override:"+pending)
				if err != nil || found != want || (found && o.Status != store.OverrideRevoked) {
					t.Errorf("resolved override found = %t, want %t (status %q, error %v)", found, want, o.Status, err)
				}
			}
			mark(audited)
			revision := publishForPruning(t, st, 1, "publish:first", start.Add(4*time.Minute))
			check(true)
			mark(pending)
			publishForPruning(t, st, revision, "publish:second", start.Add(5*time.Minute))
			check(false)
		})
	}
}

func resolvedActivation(t *testing.T, st *store.DB, at time.Time) int64 {
	t.Helper()
	ctx := t.Context()
	doc := []byte(pruningPolicy)
	candidate, err := st.CommitCandidate(ctx, historyChange("activation:stage", "candidate.create"),
		store.CandidateRecord{Parent: 1, Document: doc, Checksum: store.DocumentChecksum(doc), Actor: "tester"}, at)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := st.CommitRevision(ctx, historyChange("activation:creation", "cpa.activate"), store.RevisionChange{
		Parent: 1, Origin: "publish", Document: doc, Actor: "tester", Mode: store.ModeNormal,
		Candidate: candidate, Deadline: at.Add(time.Minute),
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	resolution := historyChange("activation:resolution", "cpa.rollback")
	resolution.Revision = 1
	resolution.Candidate = candidate
	if err := st.CommitResolution(ctx, resolution, store.Authority{Confirmed: 1, Provisional: revision}, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	return candidate
}

func resolvedOverride(t *testing.T, st *store.DB, base int64, at time.Time) {
	t.Helper()
	ctx := t.Context()
	o := store.Override{
		ID: 1, Type: store.OverrideContainment, Control: store.ControlOperation,
		Operation: "read", Target: "operation:read", Base: base, Actor: "tester",
		CreatedAt: at, ExpiresAt: at.Add(time.Minute),
	}
	if err := st.CommitOverride(ctx, historyChange("override:creation", "tpo.create"), o, at); err != nil {
		t.Fatal(err)
	}
	if err := st.CommitOverrideEnd(ctx, historyChange("override:resolution", "tpo.revoke"), o.ID,
		store.OverrideRevoked, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// The newest override is retained so its identifier cannot be reused.
	o.ID++
	if err := st.CommitOverride(ctx, historyChange("override:next", "tpo.create"), o, at.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
}

func publishForPruning(t *testing.T, st *store.DB, parent int64, id string, at time.Time) int64 {
	t.Helper()
	revision, err := st.CommitRevision(t.Context(), historyChange(id, "publish"), store.RevisionChange{
		Parent: parent, Origin: "publish", Document: []byte(pruningPolicy), Actor: "tester", Mode: store.ModeNormal, Keep: 1,
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	return revision
}

func historyChange(id, kind string) store.TransitionRecord {
	return store.TransitionRecord{ID: id, Kind: kind, Actor: "tester", Target: "test", Digest: "d"}
}

func TestPruneControlsUsesCommitOrderAfterClockReset(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	now := time.Now()
	for _, change := range []struct {
		id string
		at time.Time
	}{
		{id: "control:older", at: now.Add(time.Hour)},
		{id: "control:newer", at: now},
	} {
		if err := st.CommitControl(ctx, historyChange(change.id, "account.block"), []byte(`{}`), nil, change.at); err != nil {
			t.Fatal(err)
		}
		if err := st.MarkAudited(ctx, change.id, change.at); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PruneControls(ctx, 1); err != nil {
		t.Fatal(err)
	}
	history, err := st.History(ctx, store.HistoryFilter{Kinds: []string{"account.block"}}, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].ID != "control:newer" {
		t.Errorf("control history = %+v, want only control:newer", history)
	}
	if _, err := st.ControlResult(ctx, "control:newer"); err != nil {
		t.Errorf("newer control result: %v", err)
	}
	if _, err := st.ControlResult(ctx, "control:older"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("older control result: got %v, want no rows", err)
	}
}

func TestMigrate11To12AddsPruneIndexes(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "v11.db")
	if err := store.CreatePrivate(path); err != nil {
		t.Fatal(err)
	}
	db, err := store.Connect(ctx, path, store.JournalWAL)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyMigrations(ctx, tx, 0, 11); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	m, from, err := store.OpenForMigration(ctx, path)
	if err != nil {
		t.Fatalf("OpenForMigration(11->12): %v", err)
	}
	if from != 11 {
		if closeErr := m.Close(); closeErr != nil {
			t.Logf("close migration db: %v", closeErr)
		}
		t.Fatalf("migrated from %d, want 11", from)
	}
	if err := m.Migrate(ctx, from, historyChange("migrate:12", "operator.migrate"), time.Now().UTC()); err != nil {
		if closeErr := m.Close(); closeErr != nil {
			t.Logf("close migration db: %v", closeErr)
		}
		t.Fatalf("Migrate(11->12): %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenStore(ctx, path)
	if err != nil {
		t.Fatalf("OpenStore after migration 12: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	assertPruneIndexes(t, path)

	freshPath := filepath.Join(t.TempDir(), "fresh.db")
	if err := store.CreatePrivate(freshPath); err != nil {
		t.Fatal(err)
	}
	freshDB, err := store.Connect(ctx, freshPath, store.JournalWAL)
	if err != nil {
		t.Fatal(err)
	}
	freshTx, err := freshDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyMigrations(ctx, freshTx, 0, store.DatabaseVersion); err != nil {
		t.Fatal(err)
	}
	if err := freshTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := freshDB.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := store.OpenStore(ctx, freshPath)
	if err != nil {
		t.Fatalf("OpenStore fresh v12: %v", err)
	}
	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}
	assertPruneIndexes(t, freshPath)
}

func assertPruneIndexes(t *testing.T, path string) {
	t.Helper()
	db, err := store.Connect(t.Context(), path, store.JournalWAL)
	if err != nil {
		t.Fatalf("Connect(%s): %v", path, err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close %s: %v", path, err)
		}
	}()
	rows, err := db.QueryContext(t.Context(), `SELECT name, tbl_name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL`)
	if err != nil {
		t.Fatalf("query sqlite_master: %v", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close rows: %v", err)
		}
	}()
	got := map[string]string{}
	for rows.Next() {
		var name, table, def string
		if err := rows.Scan(&name, &table, &def); err != nil {
			t.Fatal(err)
		}
		got[name] = table + "|" + def
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"transition_result_revision":  "transition|CREATE INDEX transition_result_revision ON transition (result_revision) WHERE result_revision IS NOT NULL",
		"transition_unaudited":        "transition|CREATE INDEX transition_unaudited ON transition (audited_at) WHERE audited_at IS NULL",
		"transition_result_candidate": "transition|CREATE INDEX transition_result_candidate ON transition (result_candidate) WHERE result_candidate IS NOT NULL",
		"activation_rollback_target":  "activation|CREATE INDEX activation_rollback_target ON activation (rollback_target)",
		"activation_resolution":       "activation|CREATE INDEX activation_resolution ON activation (resolution) WHERE resolution IS NOT NULL",
		"override_base":               "override|CREATE INDEX override_base ON override (base)",
		"override_resolution_any":     "override|CREATE INDEX override_resolution_any ON override (resolution) WHERE resolution IS NOT NULL",
		"candidate_parent":            "candidate|CREATE INDEX candidate_parent ON candidate (parent) WHERE parent IS NOT NULL",
		"revision_parent":             "revision|CREATE INDEX revision_parent ON revision (parent) WHERE parent IS NOT NULL",
	}
	for name, wantDef := range want {
		if gotDef, ok := got[name]; !ok {
			t.Errorf("%s: missing expected index %s", path, name)
		} else if gotDef != wantDef {
			t.Errorf("%s: index %s =\n  %s\nwant:\n  %s", path, name, gotDef, wantDef)
		}
	}
}
