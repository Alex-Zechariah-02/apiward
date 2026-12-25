// What history and the security log must hold in the state machine tests:
// valid references, the newest versions, the answers kept, and exactly one
// record of each change and each ending.

package controller

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// history compares the stored history with the model, while a policy is
// served.
func (r *rig) history(t *rapid.T) {
	ctx, reads := r.ctx, r.c.Reads()
	versions, err := reads.Revisions(ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	held := map[int64]bool{}
	for _, v := range versions {
		held[v.ID] = true
	}
	needed := []int64{r.confirmed, r.active()}
	for id := r.oldest(); id <= int64(len(r.versions)); id++ {
		needed = append(needed, id)
	}
	for _, active := range r.governing() {
		needed = append(needed, active.base)
	}
	activations, err := reads.Activations(ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range activations {
		needed = append(needed, a.Revision, a.RollbackTarget)
		if a.Disposition != r.ended[a.Revision] {
			t.Fatalf("the trial of version %d ended %q, want %q", a.Revision, a.Disposition, r.ended[a.Revision])
		}
		r.recorded(t, a.Resolution)
	}
	rules, err := reads.Overrides(ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range rules {
		needed = append(needed, o.Base)
		if status := r.rules[o.ID-1].status; o.Status != status {
			t.Fatalf("rule %d is %q, want %q", o.ID, o.Status, status)
		}
		r.recorded(t, o.Creation)
		r.recorded(t, o.Resolution)
	}
	for _, id := range needed {
		if !held[id] {
			t.Fatalf("version %d is needed and gone", id)
		}
	}
	revision, _, err := reads.Revision(ctx, r.active())
	if err != nil || string(revision.Document) != string(mustJSON(r.version(r.active()).policy())) {
		t.Fatalf("version %d holds another policy (%v)", r.active(), err)
	}
}

// recorded checks that history holds the change a kept row names.
func (r *rig) recorded(t *rapid.T, id string) {
	if id == "" {
		return
	}
	if _, found, err := r.c.Reads().HistoryEntry(r.ctx, id); err != nil || !found {
		t.Fatalf("history names %s and does not hold it (%v)", id, err)
	}
}

// kept checks that only answers older than history keeps are gone, and
// forgets those.
func (r *rig) kept(t *rapid.T) {
	oldest := r.version(r.oldest())
	entries, err := r.c.Reads().History(r.ctx, store.HistoryFilter{}, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{}
	for _, entry := range entries {
		held[entry.ID] = true
	}
	r.calls = slices.DeleteFunc(slices.Clone(r.calls), func(made *call) bool {
		if !made.stored || held[made.record.ID] {
			return false
		}
		old := made.at.Before(oldest.at) || made.version != 0 && made.version < r.oldest()
		if !old && !r.surplus(made) {
			t.Fatalf("the answer to %s (%s) is gone", made.record.ID, made.kind)
		}
		r.gone = append(r.gone, made)
		return true
	})
}

// surplus reports a change without a version that newer ones push out. One that
// answered with a failure counts, because its refusal can be stored.
func (r *rig) surplus(made *call) bool {
	newer := 0
	for _, other := range r.calls {
		if other.turn > made.turn && other.version == 0 {
			newer++
		}
	}
	// The end of a rule by itself is a change without a version too.
	for _, ended := range r.rules {
		if ended.status == store.OverrideExpired && ended.turn >= made.turn {
			newer++
		}
	}
	return made.version == 0 && newer >= keep
}

// finish starts the gateway without a fault, repeats every change and reads
// the security log.
func (r *rig) finish(t *rapid.T) {
	r.restart(t, max(0, r.high.Sub(r.now())), 0)
	r.check(t)
	r.history(t)
	for _, made := range r.calls {
		if made.stored {
			r.repeat(t, r.ctx, made, false)
		}
	}
	r.check(t)
	if err := r.c.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	r.records(t)
}

// records counts the outcome records of the security log.
func (r *rig) records(t *rapid.T) {
	type key struct{ id, kind, reason string }
	counts, totals := map[key]int{}, map[string]int{}
	path := filepath.Join(r.dir, "audit.log")
	rotated, err := audit.RotatedFiles(path, "")
	if err != nil {
		t.Fatal(err)
	}
	// Newest first: a file says where the one before it ends.
	ends := map[string]int64{}
	events := logged(t, path, ends)
	for _, file := range slices.Backward(rotated) {
		events = append(events, logged(t, file.Path(), ends)...)
	}
	for _, event := range events {
		reason := event.Reason
		if reason == "reconciled" {
			reason = ""
		}
		counts[key{event.Transition, event.Kind, reason}]++
		totals[event.Kind]++
	}
	once := func(id, kind, reason string) {
		if n := counts[key{id, kind, reason}]; n != 1 {
			for _, event := range events {
				t.Logf("record %s", mustJSON(event))
			}
			t.Fatalf("the security log holds %d records %s of %s, want 1", n, kind, id)
		}
	}
	for _, made := range append(r.gone, r.calls...) {
		switch {
		case made.stored && made.status == http.StatusOK:
			once(made.record.ID, outcomes(made.kind), "")
		case made.stored:
			once(made.record.ID, refusals(made.kind), made.reason)
		}
	}
	expired, timed := 0, 0
	for _, ended := range r.rules {
		if ended.status == store.OverrideExpired {
			expired++
			once(store.IDExpiry.ID(ended.id), "tpo.expired", "")
		}
	}
	for version, over := range r.ended {
		if over == store.DispositionTimedOut {
			timed++
			once(store.IDTimeout.ID(version), "cpa.timed_out", "")
		}
	}
	if totals["tpo.expired"] != expired || totals["cpa.timed_out"] != timed {
		t.Fatalf("the log holds %d expiries and %d timeouts, want %d and %d", totals["tpo.expired"], totals["cpa.timed_out"], expired, timed)
	}
}

// logged reads the records of one file, and into ends, by the name of an
// earlier file, where a record says that the file's valid part ends.
func logged(t *rapid.T, path string, ends map[string]int64) []audit.Event {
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
	offset, end := int64(0), int64(len(data))
	if told, known := ends[filepath.Base(path)]; known {
		end = told
	}
	for lines.Scan() {
		if offset += int64(len(lines.Bytes()) + 1); offset > end {
			break
		}
		var event audit.Event
		if err := json.Unmarshal(lines.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.Kind == "audit.recovered" && event.File != "" {
			ends[event.File] = event.Offset
		}
		events = append(events, event)
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

// common are the steps both machines take beside their changes.
func (r *rig) common(faults ...trouble) map[string]func(*rapid.T) {
	return map[string]func(*rapid.T){
		"change": r.change, "change too": r.change, "change also": r.change, "change more": r.change,
		"again": r.again, "reuse": r.reuse, "cancel": r.cancel, "crash": r.crash,
		"wait": r.wait, "restart": r.stopped, "break": r.breaks(faults...),
	}
}

// Exactly one policy version serves, a trial never outlives its deadline, a
// stop or a crash changes nothing, and history keeps what it refers to.
func TestPolicyMachine(t *testing.T) {
	t.Parallel()
	machine(t, func(r *rig) map[string]func(*rapid.T) {
		r.moves = append(trialMoves(), "create", "revoke")
		return r.common(refused, unreceipted, unpublished, full)
	})
}

// A temporary rule that ended never grants access, and a block holds from its
// answer on, whatever fails or restarts between.
func TestRuleMachine(t *testing.T) {
	t.Parallel()
	machine(t, func(r *rig) map[string]func(*rapid.T) {
		r.moves = append(ruleMoves(), "stage", "activate", "confirm")
		return r.common(refused, unreceipted, unpublished, full)
	})
}
