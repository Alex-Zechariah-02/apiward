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

func TestReplayedReceiptsMatchFirstAnswers(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "root"})
	c := e.own(e.controllerConfig())
	ctx := t.Context()

	assertReplayMatches := func(name string, first Outcome, firstStatus int, retry func() (Outcome, int)) {
		t.Helper()
		if firstStatus != http.StatusOK {
			t.Fatalf("%s first status = %d (%+v), want 200", name, firstStatus, first)
		}
		again, status := retry()
		if status != firstStatus || again != first {
			t.Errorf("%s replay = (%d, %+v), want (%d, %+v)", name, status, again, firstStatus, first)
		}
	}

	// 1. TPO create + replay.
	createReq := OverrideRequest{Type: store.OverrideContainment, Control: store.ControlOperation, Operation: "read-a", ExpiresInSeconds: 300}
	createTx := store.TransitionRecord{
		ID: "admin:root:tpo-create-replay", Kind: store.KindCreate, Actor: "root", Target: "operation:read-a",
		Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "d-create",
	}
	created, status := c.CreateOverride(ctx, createTx, createReq)
	assertReplayMatches("tpo.create", created, status, func() (Outcome, int) { return c.CreateOverride(ctx, createTx, createReq) })

	// 2. TPO revoke + replay.
	revokeTx := store.TransitionRecord{
		ID: "admin:root:tpo-revoke-replay", Kind: store.KindRevoke, Actor: "root", Target: "override 1", Digest: "d-revoke",
	}
	revoked, status := c.RevokeOverride(ctx, revokeTx, created.Override)
	assertReplayMatches("tpo.revoke", revoked, status, func() (Outcome, int) { return c.RevokeOverride(ctx, revokeTx, created.Override) })

	// Stage two candidates for confirm and rollback lifecycles.
	doc, err := json.Marshal(storetest.Protected())
	if err != nil {
		t.Fatal(err)
	}
	checksum := store.DocumentChecksum(doc)
	stage := func(id string, expected int64) int64 {
		t.Helper()
		tx := store.TransitionRecord{
			ID: id, Kind: "candidate.create", Actor: "root", Target: "candidate",
			Expected: sql.NullInt64{Int64: expected, Valid: true}, Digest: "d-" + id,
		}
		out, code := c.StageCandidate(ctx, tx, doc)
		if code != http.StatusOK {
			t.Fatalf("stage %s: %d %+v", id, code, out)
		}
		return out.Candidate
	}

	// 3. CPA activate + replay, then CPA confirm + replay.
	cand1 := stage("admin:root:stage-1", 1)
	act1Tx := store.TransitionRecord{
		ID: "admin:root:act-1", Kind: store.KindActivate, Actor: "root", Target: "candidate 1",
		Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "d-act-1",
	}
	act1, status := c.Activate(ctx, act1Tx, cand1, checksum, 300)
	assertReplayMatches("cpa.activate", act1, status, func() (Outcome, int) { return c.Activate(ctx, act1Tx, cand1, checksum, 300) })

	confirmTx := store.TransitionRecord{
		ID: "admin:root:confirm-1", Kind: store.KindConfirm, Actor: "root", Target: "revision 2",
		Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "d-confirm-1",
	}
	confirmed, status := c.Resolve(ctx, confirmTx, act1.Revision, store.DispositionConfirmed)
	if !confirmed.Deadline.IsZero() {
		t.Fatalf("cpa.confirm first answer set deadline %v", confirmed.Deadline)
	}
	assertReplayMatches("cpa.confirm", confirmed, status, func() (Outcome, int) {
		return c.Resolve(ctx, confirmTx, act1.Revision, store.DispositionConfirmed)
	})

	// 4. CPA rollback + replay (in-process AND after restart).
	cand2 := stage("admin:root:stage-2", confirmed.Revision)
	act2Tx := store.TransitionRecord{
		ID: "admin:root:act-2", Kind: store.KindActivate, Actor: "root", Target: "candidate 2",
		Expected: sql.NullInt64{Int64: confirmed.Revision, Valid: true}, Digest: "d-act-2",
	}
	act2, status := c.Activate(ctx, act2Tx, cand2, checksum, 300)
	if status != http.StatusOK {
		t.Fatalf("activate 2: %d %+v", status, act2)
	}
	rollbackTx := store.TransitionRecord{
		ID: "admin:root:rollback-2", Kind: store.KindRollback, Actor: "root", Target: "revision 3",
		Expected: sql.NullInt64{Int64: confirmed.Revision, Valid: true}, Digest: "d-rollback-2",
	}
	rolledBack, status := c.Resolve(ctx, rollbackTx, act2.Revision, store.DispositionRolledBack)
	assertReplayMatches("cpa.rollback", rolledBack, status, func() (Outcome, int) {
		return c.Resolve(ctx, rollbackTx, act2.Revision, store.DispositionRolledBack)
	})

	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	restarted := e.own(e.controllerConfig())
	assertReplayMatches("cpa.rollback after restart", rolledBack, status, func() (Outcome, int) {
		return restarted.Resolve(ctx, rollbackTx, act2.Revision, store.DispositionRolledBack)
	})
}
