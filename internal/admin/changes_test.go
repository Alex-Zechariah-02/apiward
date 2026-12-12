// Status polling across policy changes, a complete trial and a restart.
package admin

import (
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func marker(t *testing.T, s *Server) string {
	t.Helper()
	reply := listed(s.handleStatus, "/admin/status")
	var status struct{ Changes string }
	if err := json.Unmarshal(reply.Body.Bytes(), &status); err != nil || reply.Code != http.StatusOK {
		t.Fatalf("status %d: %v", reply.Code, err)
	}
	if status.Changes == "" {
		t.Error("status lacks a nonempty changes marker")
	}
	return status.Changes
}

func TestChangesRestart(t *testing.T) {
	t.Parallel()
	c := openController(t)
	before := marker(t, testServer(c))
	cfg := c.Settings()
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	restarted, err := controller.Prepare(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := restarted.Stop(); err != nil {
			t.Error(err)
		}
	})
	if err := restarted.Open(); err != nil {
		t.Fatal(err)
	}
	if marker(t, testServer(restarted)) == before {
		t.Error("restart on the same database repeated changes")
	}
}

func TestChangesPolicy(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	ctx := t.Context()
	before := marker(t, s)
	if marker(t, s) != before {
		t.Error("idle status reads changed marker")
	}
	document, err := json.Marshal(storetest.Protected())
	if err != nil {
		t.Fatal(err)
	}
	record := func(id, kind string) store.TransitionRecord {
		return store.TransitionRecord{ID: id, Kind: kind, Actor: "root", Target: "candidate",
			Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: id}
	}
	stage := func(id string) int64 {
		result, code := c.StageCandidate(ctx, record(id, "candidate.create"), document)
		if code != http.StatusOK {
			t.Fatalf("stage %d: %+v", code, result)
		}
		if marker(t, s) != before {
			t.Error("saving a draft changed marker")
		}
		return result.Candidate
	}
	draft := stage("draft")
	if result, code := c.WithdrawCandidate(ctx, record("withdraw", "candidate.withdraw"), draft); code != http.StatusOK {
		t.Fatalf("withdraw %d: %+v", code, result)
	}
	if marker(t, s) != before {
		t.Error("withdrawal changed marker")
	}
	trial := func(id string) int64 {
		candidate := stage(id)
		stored, found, err := c.Reads().Candidate(ctx, candidate)
		if err != nil || !found {
			t.Fatalf("candidate %d missing: %v", candidate, err)
		}
		result, code := c.Activate(ctx, record("activate-"+id, store.KindActivate), candidate, stored.Checksum, 300)
		if code != http.StatusOK {
			t.Fatalf("activate %d: %+v", code, result)
		}
		return result.Revision
	}
	original := c.Current().ID()
	revision := trial("first")
	if result, code := c.Resolve(ctx, record("undo", store.KindRollback), revision, store.DispositionRolledBack); code != http.StatusOK {
		t.Fatalf("rollback %d: %+v", code, result)
	}
	if c.Current().ID() != original {
		t.Fatal("rollback did not restore original generation")
	}
	after := marker(t, s)
	if after == before {
		t.Error("trial started and undone between polls left changes equal")
	}
	before = after
	trial("second")
	if marker(t, s) == before {
		t.Error("activation left changes equal")
	}
}
