// A broken log cannot settle a stored rejection or supply an automatic intent.
package controller

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestRestartWithBrokenEvidence(t *testing.T) {
	e := newEnv(t)
	cfg := e.controllerConfig()
	base := storetest.Protected()
	now := time.Now()
	storetest.Seed(t, e.database, base, storetest.Options{Provisional: &base, Deadline: now.Add(-time.Minute)})
	db, err := store.OpenStore(t.Context(), e.database)
	if err != nil {
		t.Fatal(err)
	}
	record := store.TransitionRecord{ID: "pending", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "pending", Reason: reasonStale}
	if err := db.RecordRejection(t.Context(), record, now); err != nil {
		t.Fatal(err)
	}
	expired(t, db, now.Add(-time.Minute))
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	l := audittest.NewLog(9)
	l.Batch(audittest.Committed("damage"))
	ended := []string{"auto-expire:1", "auto-rollback:2"}
	l.Batch(audittest.Event{Kind: audit.TransitionIntent, Members: `"transition":"` + ended[0] + `"`},
		audittest.Event{Kind: audit.TransitionIntent, Members: `"transition":"` + ended[1] + `"`},
		audittest.Event{Kind: audit.TransitionRejected, Members: `"transition":"pending","reason":"` + record.Reason + `"`})
	if err := os.WriteFile(cfg.AuditLog, bytes.Replace(l.Content(), []byte("damage"), []byte("change"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	c := e.own(cfg)
	for _, id := range ended {
		assertAudited(t, c, id, store.OutcomeCommitted)
	}
	if got, found, err := c.store.Transition(t.Context(), record.ID); err != nil || !found || got.Audited {
		t.Errorf("pending rejection: audited %v found %v err %v", got.Audited, found, err)
	}
	stopController(t, c)
	for _, id := range ended {
		if got := eventsFor(t, cfg, id, audit.TransitionIntent); len(got) != 2 {
			t.Errorf("%d intents of %s, want original and retry", len(got), id)
		}
	}
}
