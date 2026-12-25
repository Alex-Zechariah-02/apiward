// Outcomes that this process recorded or tried to record and could not settle:
// the next reconciliation finds each once, without the files older than it.

package controller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// failSettling runs settleAudit on the outcome of record, its log or its store
// closed, so that the record or its receipt fails.
func failSettling(t *testing.T, e *env, c *Controller, record store.TransitionRecord, recorded bool) {
	t.Helper()
	log, db := c.audit, c.store
	defer func() { c.audit, c.store = log, db }()
	if recorded {
		path := filepath.Join(e.dir, "closed.db")
		storetest.Seed(t, path, storetest.Protected(), storetest.Options{})
		closed, err := store.OpenStore(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		if err := closed.Close(); err != nil {
			t.Fatal(err)
		}
		c.store = closed
	} else {
		c.audit = audit.OpenAudit(filepath.Join(e.dir, "closed.log"), audit.Settings{MaxBytes: MinAuditBytes, MaxFiles: MinAuditFiles})
		if err := c.audit.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.settleAudit(t.Context(), record.ID, rejectionEvent(record)); (err == nil) != recorded {
		t.Fatalf("recording the outcome: %v, want it recorded: %t", err, recorded)
	}
}

// rotateLog commits records until the log of c has files rotated files.
func rotateLog(t *testing.T, c *Controller, files int64) {
	t.Helper()
	long := audit.Event{Kind: audit.RequestAdmitted, Path: strings.Repeat("p", audit.MaxLoggedPath)}
	for {
		if _, _, held, _ := c.audit.Usage(); held > files {
			return
		}
		if err := c.audit.Commit(t.Context(), long); err != nil {
			t.Fatal(err)
		}
	}
}

// damageOld adds a rotated file from an hour ago that no search can read.
func damageOld(t *testing.T, cfg Config) string {
	t.Helper()
	damaged := securitylog.RotatedName(cfg.AuditLog, time.Now().Add(-time.Hour)) + securitylog.PackedSuffix
	if err := os.WriteFile(damaged, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	return damaged
}

// After the wall clock is set back an hour, the controller's time stays an hour
// ahead of the times in the log. An outcome recorded then, whose receipt was
// not stored, is found again however often the log has rotated since.
func TestClockSetBackRecordsOneOutcome(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	cfg := e.controllerConfig()
	cfg.AuditMaxBytes = MinAuditBytes
	c := e.own(cfg)
	rotateLog(t, c, 1)
	record := store.TransitionRecord{ID: "refused", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "refused", Reason: reasonStale}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.store.RecordRejection(t.Context(), record, c.clock.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	failSettling(t, e, c, record, true)
	if stored, found, err := c.store.Transition(t.Context(), record.ID); err != nil || !found || stored.Audited {
		t.Fatalf("stored outcome %+v, found %t (%v); want it without a receipt", stored, found, err)
	}
	rotateLog(t, c, 3)
	c.reconcile(c.clock.Now())
	if c.mode() != store.ModeNormal {
		t.Fatalf("state %q, want normal", c.mode())
	}
	assertAudited(t, c, record.ID, store.OutcomeRejected)
	if got := eventsFor(t, cfg, record.ID, audit.TransitionRejected); len(got) != 1 {
		t.Errorf("%d outcome records, want 1", len(got))
	}
}

// An outcome that never reached the log is recorded without a read of the files
// from before the attempt: one of them is damaged, which fails a search of it.
func TestAbsentOutcomeLeavesOldFilesUnread(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	cfg := e.controllerConfig()
	c := e.own(cfg)
	record := store.TransitionRecord{ID: "refused", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "refused", Reason: reasonStale}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.store.RecordRejection(t.Context(), record, c.clock.Now()); err != nil {
		t.Fatal(err)
	}
	failSettling(t, e, c, record, false)
	damaged := damageOld(t, cfg)
	if err := c.reconcileAudit(t.Context(), c.clock.Now()); err != nil {
		t.Fatalf("reconciling beside a damaged older file: %v", err)
	}
	if err := os.Remove(damaged); err != nil {
		t.Fatal(err)
	}
	assertAudited(t, c, record.ID, store.OutcomeRejected)
	if got := eventsFor(t, cfg, record.ID, audit.TransitionRejected); len(got) != 1 {
		t.Errorf("%d outcome records, want 1", len(got))
	}
}

// A search that found no record reads no file twice: when the record it was for
// then fails, the next attempt searches only what the log has written since.
func TestFailedRecordSearchesOldFilesOnce(t *testing.T) {
	t.Parallel()
	record := store.TransitionRecord{ID: "refused", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "refused", Reason: reasonStale}
	for name, tc := range map[string]struct {
		kind   string
		record func(*testing.T, *Controller) error
	}{
		"outcome": {audit.TransitionRejected, func(t *testing.T, c *Controller) error { return c.reconcileAudit(t.Context(), c.clock.Now()) }},
		"intent": {audit.TransitionIntent, func(t *testing.T, c *Controller) error {
			return c.settleIntents(t.Context(), []store.TransitionRecord{record})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
			cfg := e.controllerConfig()
			cfg.AuditMaxBytes, cfg.AuditMaxFiles, cfg.AuditWhenFull = MinAuditBytes, MinAuditFiles, audit.FullRefuse
			c := e.own(cfg)
			c.mu.Lock()
			defer c.mu.Unlock()
			if err := c.store.RecordRejection(t.Context(), record, c.clock.Now()); err != nil {
				t.Fatal(err)
			}
			c.serve(string(StateReconcile), nil) // as before authority is restored
			for c.audit.Commit(t.Context(), audit.Event{Kind: audit.RequestAdmitted}) == nil {
			}
			if err := tc.record(t, c); err == nil {
				t.Fatal("a full log took the record")
			}
			rotated, err := audit.RotatedFiles(cfg.AuditLog, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(rotated[0].Path()); err != nil {
				t.Fatal(err)
			}
			if err := c.audit.Commit(t.Context(), audit.Event{Kind: audit.RequestAdmitted}); err != nil {
				t.Fatalf("a record once there is room: %v", err)
			}
			damaged := damageOld(t, cfg)
			if err := tc.record(t, c); err != nil {
				t.Fatalf("a second attempt beside a damaged older file: %v", err)
			}
			if err := os.Remove(damaged); err != nil {
				t.Fatal(err)
			}
			if got := eventsFor(t, cfg, record.ID, tc.kind); len(got) != 1 {
				t.Errorf("%d records, want 1", len(got))
			}
		})
	}
}
