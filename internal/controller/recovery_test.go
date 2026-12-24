// Stored rejection receipts and audit recovery across a controller restart.

package controller

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestStoredRejectionIsDurablyAudited(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	cfg := e.controllerConfig()
	c := e.own(cfg)
	change := Change{ID: "stale-policy", Expected: 0}
	result, status := c.Publish(t.Context(), "admin", change)
	if status != http.StatusConflict || result.Reason != reasonStale {
		t.Fatalf("publication returned %d %+v", status, result)
	}
	stored, found, err := c.store.Transition(t.Context(), change.ID)
	if err != nil || !found {
		t.Fatalf("reading rejection: found %t, %v", found, err)
	}
	if !stored.Audited {
		t.Error("publication returned before the rejection's audit receipt was stored")
	}
	if got := eventsFor(t, cfg, change.ID, audit.TransitionRejected); len(got) != 1 {
		t.Errorf("rejections before closing the log: %d, want 1", len(got))
	}
}

func TestRestartBackfillsStoredRejections(t *testing.T) {
	for _, tc := range []struct{ kind, event string }{
		{store.KindPublish, audit.TransitionRejected},
		{store.KindActivate, "cpa.rejected"},
		{store.KindCreate, "tpo.rejected"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
			cfg := e.controllerConfig()
			c := e.own(cfg)
			record := store.TransitionRecord{
				ID: "refused-change", Kind: tc.kind, Actor: "admin", Target: "policy target",
				Digest: "refused", Reason: reasonPrecondition, Field: "expected_revision",
			}
			if err := c.store.RecordRejection(t.Context(), record, time.Now()); err != nil {
				t.Fatal(err)
			}
			if result, status, found := c.replay(t.Context(), record); !found || status != http.StatusServiceUnavailable || result.Reason != reasonOutcomePending {
				t.Errorf("pending replay returned %d %+v, found %t", status, result, found)
			}
			if tc.event == audit.TransitionRejected {
				// An unavailable attempt with this ID is a different refusal.
				event := audit.Event{Kind: tc.event, Transition: record.ID, Actor: record.Actor, Reason: reasonUnavailable}
				if err := c.audit.Commit(t.Context(), event); err != nil {
					t.Fatal(err)
				}
			}
			stopController(t, c)
			if tc.kind == store.KindCreate {
				appendTornRejection(t, cfg.AuditLog, tc.event, record)
			}

			restarted := e.own(cfg)
			if restarted.State() != store.ModeNormal {
				t.Fatalf("restart state %q, want normal", restarted.State())
			}
			if result, status, found := restarted.replay(t.Context(), record); !found || status != http.StatusPreconditionFailed || result.Reason != record.Reason || result.Field != record.Field {
				t.Errorf("recovered replay returned %d %+v, found %t", status, result, found)
			}
			assertAudited(t, restarted, record.ID, store.OutcomeRejected)
			events := eventsFor(t, cfg, record.ID, tc.event)
			for _, event := range events {
				if event.Reason == record.Reason && event.Actor == record.Actor && event.Target == record.Target {
					return
				}
			}
			t.Errorf("rejection with the stored reason, actor and target missing from %+v", events)
		})
	}
}

func appendTornRejection(t *testing.T, path, kind string, record store.TransitionRecord) {
	t.Helper()
	event := audit.Event{Schema: audit.EventSchema, ID: "interrupted-1", Seq: 1, Time: time.Now().UTC(), Kind: kind,
		Transition: record.ID, Actor: record.Actor, Target: "torn", Reason: record.Reason}
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.Write(data)
	if err := errors.Join(err, file.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestRestartReusesDurableOutcomes(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	cfg := e.controllerConfig()
	ctx := t.Context()
	c := e.own(cfg)
	now := time.Now()
	committed := store.TransitionRecord{ID: "committed-update", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "committed"}
	document := mustJSON(storetest.Protected())
	change := store.RevisionChange{Parent: 1, Origin: store.KindPublish, Document: document, Actor: committed.Actor, Mode: store.ModeNormal}
	revision, err := c.store.CommitRevision(ctx, committed, change, now)
	if err != nil {
		t.Fatal(err)
	}
	rejected := store.TransitionRecord{ID: "rejected-override", Kind: store.KindCreate, Actor: "admin", Target: "override", Digest: "rejected", Reason: reasonPrecondition}
	if err := c.store.RecordRejection(ctx, rejected, now); err != nil {
		t.Fatal(err)
	}
	written := []audit.Event{
		{Kind: "transition.published", Transition: committed.ID, Actor: committed.Actor, Revision: revision},
		{Kind: "tpo.rejected", Transition: rejected.ID, Actor: rejected.Actor, Target: rejected.Target, Reason: rejected.Reason},
	}
	for _, event := range written {
		if err := c.audit.Commit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	stopController(t, c)
	cfg.AuditStorage.Archive = filepath.Join(e.dir, "archive")
	packOutcomeLog(t, cfg, now)

	restarted := e.own(cfg)
	if g := restarted.Current(); g == nil || g.Revision() != revision {
		t.Fatalf("published generation %+v, want revision %d", g, revision)
	}
	assertAudited(t, restarted, committed.ID, store.OutcomeCommitted)
	assertAudited(t, restarted, rejected.ID, store.OutcomeRejected)
	stopController(t, restarted)
	for _, event := range written {
		if got := eventsFor(t, cfg, event.Transition, event.Kind); len(got) != 1 {
			t.Errorf("%s records for %s: %d, want 1", event.Kind, event.Transition, len(got))
		}
	}
}

func TestPruningKeepsRejectionsPendingAudit(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	c := e.own(e.controllerConfig())
	ctx := t.Context()
	now := time.Now()
	for _, id := range []string{"pending-refusal", "audited-refusal"} {
		record := store.TransitionRecord{ID: id, Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: id, Reason: reasonStale}
		if err := c.store.RecordRejection(ctx, record, now.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.store.MarkAudited(ctx, "audited-refusal", now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	newer := store.TransitionRecord{ID: "newer-refusal", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "newer", Reason: reasonStale}
	if err := c.store.RecordRejection(ctx, newer, now); err != nil {
		t.Fatal(err)
	}
	if err := c.store.PruneControls(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, found, err := c.store.Transition(ctx, "pending-refusal"); err != nil || !found {
		t.Errorf("after control pruning: pending refusal found %t, %v", found, err)
	}
	if _, found, err := c.store.Transition(ctx, "audited-refusal"); err != nil || found {
		t.Errorf("after control pruning: audited refusal found %t, %v", found, err)
	}
	change := store.RevisionChange{Parent: 1, Origin: store.KindPublish, Document: mustJSON(storetest.Protected()), Actor: "admin", Mode: store.ModeNormal, Keep: 1}
	next := store.TransitionRecord{ID: "next-policy", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "next"}
	if _, err := c.store.CommitRevision(ctx, next, change, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, found, err := c.store.Transition(ctx, "newer-refusal"); err != nil || !found {
		t.Errorf("after revision pruning: pending refusal found %t, %v", found, err)
	}
}

func packOutcomeLog(t *testing.T, cfg Config, now time.Time) {
	t.Helper()
	data, err := os.ReadFile(cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	stamp := now.UTC().Format(time.RFC3339Nano)
	var packed bytes.Buffer
	w, err := gzip.NewWriterLevel(&packed, gzip.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	w.Comment = fmt.Sprintf("first=%s last=%s sha256=%x bytes=%d", stamp, stamp, sha256.Sum256(data), len(data))
	_, err = w.Write(data)
	if err := errors.Join(err, w.Close()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg.AuditStorage.Archive, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.AuditStorage.Archive, filepath.Base(cfg.AuditLog)+".1.gz")
	if err := os.WriteFile(path, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.AuditLog); err != nil {
		t.Fatal(err)
	}
}

func stopController(t *testing.T, c *Controller) {
	t.Helper()
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
}

func assertAudited(t *testing.T, c *Controller, id, outcome string) {
	t.Helper()
	record, found, err := c.store.Transition(t.Context(), id)
	if err != nil || !found || !record.Audited || record.Outcome != outcome {
		t.Errorf("transition %s: %+v, found %t, err %v; want audited %s", id, record, found, err, outcome)
	}
}

func eventsFor(t *testing.T, cfg Config, id, kind string) []audit.Event {
	t.Helper()
	files, err := audit.RotatedFiles(cfg.AuditLog, cfg.AuditStorage.Archive)
	if err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	for _, file := range files {
		events = append(events, eventsIn(t, file.Path(), id, kind)...)
	}
	return append(events, eventsIn(t, cfg.AuditLog, id, kind)...)
}

func eventsIn(t *testing.T, path, id, kind string) []audit.Event {
	t.Helper()
	file, err := audit.OpenRecords(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(file)
	if err := errors.Join(err, file.Close()); err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	lines := bufio.NewScanner(bytes.NewReader(audit.Content(data)))
	lines.Buffer(nil, audit.MaxRecordBytes)
	for lines.Scan() {
		var event audit.Event
		if err := json.Unmarshal(lines.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.Transition == id && event.Kind == kind {
			events = append(events, event)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

// The gateway names an expiry itself: a refused one is recorded in the log
// but leaves no stored transition, so the next attempt can run.
func TestRefusedExpiryKeepsItsIdentity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	c := e.own(e.controllerConfig())
	expiry := store.TransitionRecord{ID: "expire-1", Kind: store.KindExpire, Actor: "gateway", Target: "override 1", Digest: "expire"}
	if result, _ := c.reject(t.Context(), expiry, reasonTargetInvalid, "", time.Now()); result.Reason != reasonTargetInvalid {
		t.Fatalf("refusal: %+v", result)
	}
	if _, found, err := c.store.Transition(t.Context(), expiry.ID); err != nil || found {
		t.Fatalf("the refused expiry is stored: %v, %v", found, err)
	}
}
