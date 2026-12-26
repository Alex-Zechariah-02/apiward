// Publication receipts at a start for changes committed before a crash: only
// what the restarted gateway serves is recorded as published.

package controller

import (
	"context"
	"database/sql"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// crashed holds the changes that a gateway committed and never published.
type crashed struct {
	ended []string // their time ran out before the restart
	live  []string // still in force at the restart
}

// commitUnpublished commits, as before a crash, a trial, a temporary rule and
// an address block that end at past, and a rule and a block that do not.
func commitUnpublished(t *testing.T, path string, past time.Time) crashed {
	t.Helper()
	ctx := t.Context()
	created := past.Add(-time.Minute)
	db, err := store.OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	record := func(id, kind, target string) store.TransitionRecord {
		return store.TransitionRecord{ID: id, Kind: kind, Actor: "admin", Target: target, Digest: id}
	}
	for i, rule := range []struct {
		id, operation string
		expires       time.Time
	}{{"ended-rule", "read-b", past}, {"live-rule", "read-a", past.Add(time.Hour)}} {
		o, err := operationContainment(rule.operation, 60).check()
		if err != nil {
			t.Fatal(err)
		}
		o.ID, o.Base, o.Actor = int64(i+1), 1, "admin"
		o.CreatedAt, o.ExpiresAt = created, rule.expires
		if err := db.CommitOverride(ctx, record(rule.id, store.KindCreate, rule.operation), o, created); err != nil {
			t.Fatal(err)
		}
	}
	// The repeated block changes nothing, so it keeps and answers the first entry.
	for i, block := range []struct {
		id, cidr string
		expires  time.Time
	}{{"ended-block", "192.0.2.0/24", past}, {"live-block", "198.51.100.0/24", past.Add(time.Hour)}, {"repeated-block", "198.51.100.0/24", past.Add(time.Hour)}} {
		at := created.Add(time.Duration(i) * time.Millisecond)
		entry := store.BlockedAddress{Range: block.cidr, Prefix: netip.MustParsePrefix(block.cidr), Reason: "scan", BlockedBy: "admin", BlockedAt: store.Instant(created), ExpiresAt: &block.expires}.Owned()
		err := db.CommitControl(ctx, record(block.id, store.KindAddressBlock, block.cidr), mustJSON(entry), func(tx *sql.Tx) error {
			return store.SaveBlockedAddress(ctx, tx, entry, at)
		}, at)
		if err != nil {
			t.Fatal(err)
		}
	}
	commitTrial(ctx, t, db, record("ended-trial", store.KindActivate, "policy"), past)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return crashed{ended: []string{"ended-rule", "ended-block", "ended-trial"}, live: []string{"live-rule", "live-block", "repeated-block"}}
}

// commitTrial stages a candidate and commits its activation as change, with
// the given deadline.
func commitTrial(ctx context.Context, t *testing.T, db *store.DB, change store.TransitionRecord, deadline time.Time) {
	t.Helper()
	document := mustJSON(storetest.Protected())
	created := deadline.Add(-time.Minute)
	stage := store.TransitionRecord{ID: "staged", Kind: store.KindStage, Actor: "admin", Target: "policy", Digest: "staged"}
	candidate, err := db.CommitCandidate(ctx, stage, store.CandidateRecord{Parent: 1, Document: document, Checksum: store.DocumentChecksum(document), Actor: "admin"}, created)
	if err != nil {
		t.Fatal(err)
	}
	trial := store.RevisionChange{Parent: 1, Origin: store.KindPublish, Document: document, Actor: "admin", Mode: store.ModeNormal, Candidate: candidate, Deadline: deadline}
	if _, err := db.CommitRevision(ctx, change, trial, created); err != nil {
		t.Fatal(err)
	}
}

func TestRestartPublishesOnlyWhatItServes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "admin"})
	changes := commitUnpublished(t, e.database, time.Now().Add(-time.Minute))
	c := e.own(e.controllerConfig())
	if g := c.Current(); g == nil || g.Revision() != 1 || len(g.Overrides()) != 1 {
		t.Fatalf("after the restart: generation %+v, want revision 1 with one rule", g)
	}
	published := func(id string) bool {
		t.Helper()
		entry, found, err := c.store.HistoryEntry(t.Context(), id)
		if err != nil || !found {
			t.Fatalf("history entry %s: found %t, %v", id, found, err)
		}
		return entry.PublishedAt != nil
	}
	for _, id := range changes.ended {
		if published(id) {
			t.Errorf("%s was never served but is recorded as published", id)
		}
	}
	for _, id := range append(changes.live, store.IDExpiry.ID(int64(1)), store.IDTimeout.ID(int64(2))) {
		if !published(id) {
			t.Errorf("%s is in force without a publication receipt", id)
		}
	}

	// The ended block's range is blocked again: that is another change.
	again := store.BlockedAddress{Range: "192.0.2.0/24", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Reason: "scan"}
	if body, status := c.BlockAddress(t.Context(), store.TransitionRecord{ID: "new-block", Actor: "admin", Target: again.Range, Digest: "new"}, again); status != http.StatusOK {
		t.Fatalf("blocking the range again: %d %s", status, body)
	}
	stopController(t, c)
	c = e.own(e.controllerConfig())
	if published("ended-block") {
		t.Error("the ended block is recorded as published because a later change blocks its range")
	}
}
