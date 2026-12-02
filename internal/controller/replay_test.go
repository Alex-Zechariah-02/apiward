// Idempotent replay: a change retried with its key gets the first answer,
// a refusal's field included.

package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestReplayedRefusalNamesItsField(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c := e.own(e.controllerConfig())
	refused := store.TransitionRecord{ID: "admin:alice:0123456789abcdef", Kind: "candidate.create", Actor: "alice", Target: "candidate", Digest: "d"}
	first, firstStatus := c.reject(t.Context(), refused, "SCHEMA_INVALID", "operations[2].rate", time.Now())
	again, status, found := c.replay(t.Context(), refused)
	if !found || status != firstStatus || again.Reason != first.Reason || again.Field != first.Field || again.Field != "operations[2].rate" {
		t.Fatalf("retried refusal %+v (%d, found %t), first %+v (%d)", again, status, found, first, firstStatus)
	}
}

func TestReceiptRecordedAfterDeadline(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{Administrator: "root"})
	c := e.own(e.controllerConfig())
	const reason = "deadline test"
	request := struct {
		Reason string `json:"reason"`
	}{reason}
	digest, err := store.Digest(store.KindAccountBlock, "cust-600", sql.NullInt64{}, request)
	if err != nil {
		t.Fatal(err)
	}
	record := store.TransitionRecord{ID: "admin:root:receipt-after-deadline", Kind: store.KindAccountBlock, Actor: "root", Target: "cust-600", Digest: digest}
	now := compile.TrustedNow().UTC().Truncate(time.Millisecond)
	entry := store.BlockedAccount{Subject: record.Target, Reason: reason, BlockedBy: record.Actor, BlockedAt: now}
	body, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	change := func(tx *sql.Tx) error { return store.SaveBlockedAccount(ctx, tx, entry) }
	if err := c.store.CommitControl(ctx, record, body, change, now); err != nil {
		t.Fatal(err)
	}

	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	outcome := Outcome{Transition: record.ID, Outcome: store.OutcomeCommitted}
	event := audit.Event{Kind: record.Kind, Transition: record.ID, Actor: record.Actor, Target: record.Target}
	if _, status := c.finish(expired, outcome, event); status != http.StatusOK {
		t.Fatalf("finish answered %d, want %d", status, http.StatusOK)
	}

	stored, found, err := c.store.Transition(t.Context(), record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !found || !stored.Audited {
		t.Fatalf("transition found %t audited %t, want an audited transition", found, stored.Audited)
	}
	if _, status, done := c.replay(t.Context(), record); !done || status != http.StatusOK {
		t.Fatalf("replay answered (%d, found %t), want %d", status, done, http.StatusOK)
	}
}
