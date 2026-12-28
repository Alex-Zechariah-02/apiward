// Recovery of automatic settlements interrupted after their audit intents.

package controller

import (
	"errors"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// expired stores override 1 of base policy 1, which ended at end.
func expired(t *testing.T, db *store.DB, end time.Time) {
	t.Helper()
	creation := store.TransitionRecord{ID: "override-creation", Kind: store.KindCreate, Actor: "admin", Target: "read-b", Digest: "create"}
	override, err := operationContainment("read-b", 60).check()
	if err != nil {
		t.Fatal(err)
	}
	override.ID, override.Base = 1, 1
	override.CreatedAt, override.ExpiresAt = end.Add(-time.Minute), end
	override.Actor = creation.Actor
	if err := db.CommitOverride(t.Context(), creation, override, override.CreatedAt); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkAudited(t.Context(), creation.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRestartReusesSettlementIntents(t *testing.T) {
	e := newEnv(t)
	cfg := e.controllerConfig()
	ctx := t.Context()
	deadline := time.Now().Add(-time.Minute)
	base := storetest.Protected()
	storetest.Seed(t, e.database, base, storetest.Options{Provisional: &base, Deadline: deadline})
	db, err := store.OpenStore(t.Context(), e.database)
	if err != nil {
		t.Fatal(err)
	}
	expired(t, db, deadline)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	ids := []string{"auto-expire:1", "auto-rollback:2"}
	paths := []string{cfg.AuditLog + ".1", cfg.AuditLog}
	for i, path := range paths {
		log := audit.OpenAudit(path, audit.Settings{Append: true, MaxBytes: audit.DefaultAuditBytes, MaxFiles: audit.DefaultAuditFiles})
		err := log.Commit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: ids[i], Actor: "controller"})
		if err := errors.Join(err, log.Close(ctx)); err != nil {
			t.Fatal(err)
		}
	}

	restarted := e.own(cfg)
	if g := restarted.Current(); g == nil || g.Revision() != 1 || len(g.Overrides()) != 0 {
		t.Fatalf("after settlement: generation %+v, want revision 1 with no overrides", g)
	}
	for _, id := range ids {
		assertAudited(t, restarted, id, store.OutcomeCommitted)
	}
	stopController(t, restarted)
	for _, id := range ids {
		if got := eventsFor(t, cfg, id, audit.TransitionIntent); len(got) != 1 {
			t.Errorf("intents for %s: %d, want 1", id, len(got))
		}
	}
}
