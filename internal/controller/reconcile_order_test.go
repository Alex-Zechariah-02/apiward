// The order of a reconciliation: its record is saved before a policy is
// published, and publication receipts follow the generation. A log that fails
// is asked again each second.

package controller

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// The controller's log messages at which the tests act.
const (
	receiptMissing = "recording audit receipt"
	outcomeMissing = "outcome event not recorded"
	unavailableNow = "protected admission unavailable"
)

// cues runs the action of a message when the controller logs it, so a test
// acts between two steps of work that holds the controller's lock.
type cues map[string]func(detail string)

func (q cues) Enabled(context.Context, slog.Level) bool { return true }
func (q cues) WithAttrs([]slog.Attr) slog.Handler       { return q }
func (q cues) WithGroup(string) slog.Handler            { return q }

func (q cues) Handle(_ context.Context, r slog.Record) error {
	act := q[r.Message]
	if act == nil {
		return nil
	}
	detail := ""
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "detail" {
			detail = a.Value.String()
		}
		return true
	})
	act(detail)
	return nil
}

// withdrawn takes the policy of c away, as before authority is restored, and
// stores a rule for each operation whose time ran out a minute ago. The caller
// holds the lock of c.
func withdrawn(t *testing.T, c *Controller, operations ...string) {
	t.Helper()
	end := time.Now().Add(-time.Minute)
	for i, operation := range operations {
		o, err := operationContainment(operation, 60).check()
		if err != nil {
			t.Fatal(err)
		}
		o.ID, o.Base, o.Actor = int64(i+1), 1, "admin"
		o.CreatedAt, o.ExpiresAt = end.Add(-time.Minute), end
		creation := store.TransitionRecord{ID: "create-" + operation, Kind: store.KindCreate, Actor: "admin", Target: operation, Digest: operation}
		if err := c.store.CommitOverride(t.Context(), creation, o, o.CreatedAt); err != nil {
			t.Fatal(err)
		}
		if err := c.store.MarkAudited(t.Context(), creation.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	c.serve(string(StateReconcile), nil)
}

// closedLog is a security log that refuses every record.
func closedLog(t *testing.T, e *env) *audit.AuditLog {
	t.Helper()
	log := audit.OpenAudit(filepath.Join(e.dir, "closed.log"), audit.Settings{MaxBytes: MinAuditBytes, MaxFiles: MinAuditFiles})
	if err := log.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	return log
}

// refuseReceipts makes the database refuse the receipt in column of every
// transition, or none when column is empty. The open database admits no other
// connection, so the statement runs on the store's own.
func refuseReceipts(t *testing.T, c *Controller, column string) {
	t.Helper()
	statement := "DROP TRIGGER IF EXISTS temp.broken"
	if column != "" {
		statement += "; CREATE TEMP TRIGGER broken BEFORE UPDATE OF " + column + " ON main.\"transition\" BEGIN SELECT RAISE(ABORT, 'refused receipt'); END"
	}
	var failed error
	err := c.store.CommitControl(t.Context(), store.TransitionRecord{}, nil, func(tx *sql.Tx) error {
		_, failed = tx.Exec("COMMIT; " + statement)
		return errArmed
	}, time.Now())
	if failed != nil || !errors.Is(err, errArmed) {
		t.Fatalf("setting the receipts to refuse to %q: %v, %v", column, failed, err)
	}
}

func publisher(t *testing.T, c *Controller, id string) string {
	t.Helper()
	entry, found, err := c.store.HistoryEntry(t.Context(), id)
	if err != nil || !found {
		t.Fatalf("history entry %s: found %t, %v", id, found, err)
	}
	return entry.PublishedBy
}

func TestNothingIsPublishedBeforeItsRecord(t *testing.T) {
	t.Parallel()
	for name, operations := range map[string][]string{"nothing ended": nil, "a rule ended": {"read-b"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
			cfg := e.controllerConfig()
			c := e.own(cfg)
			c.mu.Lock()
			defer c.mu.Unlock()
			withdrawn(t, c, operations...)
			log, refusing, published := c.audit, closedLog(t, e), c.changes.Load()
			cause := ""
			c.logger = slog.New(cues{
				receiptMissing: func(string) { c.audit = refusing }, // after the outcome of the ended rule
				unavailableNow: func(detail string) { cause = detail },
			})
			if len(operations) == 0 {
				c.audit = refusing
			}
			refuseReceipts(t, c, "audited_at")
			c.reconcile(c.clock.Now())
			c.stopRetry()
			c.audit = log
			if c.mode() != string(StateReconcile) || !strings.HasPrefix(cause, "recording the reconciliation: ") {
				t.Fatalf("state %q with cause %q, want the record of the reconciliation refused", c.mode(), cause)
			}
			if got := c.changes.Load(); got != published {
				t.Errorf("%d publications without the record", got-published)
			}
			ended := store.IDExpiry.ID(1)
			if len(operations) > 0 {
				if by := publisher(t, c, ended); by != "" {
					t.Errorf("the ending has a publication receipt by %q before any publication", by)
				}
				// The log works, and the receipts still fail: the generation comes first.
				refuseReceipts(t, c, "published_at")
				c.reconcile(c.clock.Now())
				c.stopRetry()
				if c.mode() != string(stateStore) || c.changes.Load() != published+1 {
					t.Fatalf("state %q after %d publications, want one before the refused receipt", c.mode(), c.changes.Load()-published)
				}
				published++
			}
			refuseReceipts(t, c, "")
			c.reconcile(c.clock.Now())
			if g := c.generation(); c.mode() != store.ModeNormal || g == nil || len(g.Overrides()) != 0 || c.changes.Load() != published+1 {
				t.Fatalf("state %q with generation %+v once the log works", c.mode(), g)
			}
			if len(operations) == 0 {
				return
			}
			if by := publisher(t, c, ended); by != "reconciliation" {
				t.Errorf("publication receipt by %q, want reconciliation", by)
			}
			assertAudited(t, c, ended, store.OutcomeCommitted)
			if got := eventsFor(t, cfg, ended, "tpo.expired"); len(got) != 1 {
				t.Errorf("%d expiry outcomes, want 1", len(got))
			}
		})
	}
}

// Of several endings the second outcome is refused, and the log works again
// right after it: the reconciliation still ends without a publication.
func TestFailedOutcomeStopsTheRestore(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		operations []string
		trial      bool // a trial whose time ran out too, which ends last
		outcomes   map[string]string
	}{
		"an expiry before another": {[]string{"read-a", "read-b", "write-a"}, false, map[string]string{
			store.IDExpiry.ID(1): "tpo.expired", store.IDExpiry.ID(2): "tpo.expired", store.IDExpiry.ID(3): "tpo.expired"}},
		"the timeout": {[]string{"read-a"}, true, map[string]string{
			store.IDExpiry.ID(1): "tpo.expired", store.IDTimeout.ID(2): "cpa.timed_out"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
			cfg := e.controllerConfig()
			c := e.own(cfg)
			c.mu.Lock()
			defer c.mu.Unlock()
			withdrawn(t, c, tc.operations...)
			if tc.trial {
				activation := store.TransitionRecord{ID: "trial", Kind: store.KindActivate, Actor: "admin", Target: "policy", Digest: "trial"}
				commitTrial(t.Context(), t, c.store, activation, time.Now().Add(-time.Minute))
				for _, id := range []string{"staged", activation.ID} {
					if err := c.store.MarkAudited(t.Context(), id, time.Now()); err != nil {
						t.Fatal(err)
					}
				}
			}
			log, refusing, published := c.audit, closedLog(t, e), c.changes.Load()
			refused := 0
			c.logger = slog.New(cues{
				receiptMissing: func(string) {
					if refused == 0 {
						c.audit = refusing
					}
				},
				outcomeMissing: func(string) { c.audit, refused = log, refused+1 },
			})
			refuseReceipts(t, c, "audited_at")
			c.reconcile(c.clock.Now())
			c.stopRetry()
			if refused != 1 {
				t.Fatalf("%d outcomes were refused, want 1", refused)
			}
			if c.mode() != string(StateReconcile) || c.generation() != nil || c.changes.Load() != published {
				t.Errorf("state %q after %d publications, want none", c.mode(), c.changes.Load()-published)
			}
			if got := eventsFor(t, cfg, "", "controller.reconciled"); len(got) != 1 {
				t.Errorf("%d reconciliations recorded, want only that of the start", len(got))
			}
			refuseReceipts(t, c, "")
			c.reconcile(c.clock.Now())
			if c.mode() != store.ModeNormal {
				t.Fatalf("state %q once the log works", c.mode())
			}
			for id, kind := range tc.outcomes {
				assertAudited(t, c, id, store.OutcomeCommitted)
				if got := eventsFor(t, cfg, id, kind); len(got) != 1 {
					t.Errorf("%d outcomes of %s, want 1", len(got), id)
				}
			}
		})
	}
}

func TestReconcileRetriesEachSecond(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	cfg := e.controllerConfig()
	cfg.AuditMaxBytes, cfg.AuditMaxFiles, cfg.AuditWhenFull = MinAuditBytes, MinAuditFiles, audit.FullRefuse
	c := e.own(cfg)
	outages := 0
	c.mu.Lock()
	c.logger = slog.New(cues{unavailableNow: func(string) { outages++ }})
	c.unavailable(StateReconcile, "test")
	c.mu.Unlock()
	for c.audit.Commit(t.Context(), audit.Event{Kind: audit.RequestAdmitted}) == nil {
	}
	lost := c.audit.Lost()
	for try := range 4 {
		c.retryAuthority()
		c.mu.Lock()
		if c.retry == nil || c.retryWait != firstRetry {
			t.Errorf("try %d: the next is armed %t after %v, want %v", try, c.retry != nil, c.retryWait, firstRetry)
		}
		if outages != 1 || c.audit.Lost() != lost {
			t.Errorf("try %d: %d outages reported and %d records refused, want 1 and 0", try, outages, c.audit.Lost()-lost)
		}
		c.stopRetry()
		c.mu.Unlock()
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
	c.retryAuthority()
	if c.State() != store.ModeNormal || c.Current() == nil {
		t.Fatalf("state %q once the log works", c.State())
	}
}
