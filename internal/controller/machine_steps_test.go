// The steps of the state machine tests: how one change, its repeat, a crash in
// the middle of it and a wait are done and judged.

package controller

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pgregory.net/rapid"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// call is one change with its key and the answer it must keep.
type call struct {
	move
	record  store.TransitionRecord
	body    string
	status  int
	reason  string
	version int64
	at      time.Time
	turn    int
	// stored is set once the answer is kept under the key.
	stored bool
	// pending is set while the record of the answer may have no receipt.
	pending   bool
	restarted bool
}

// pick draws a new change.
func (r *rig) pick(t *rapid.T) *call {
	m := r.makers()[rapid.SampledFrom(r.moves).Draw(t, "move")](t)
	r.keys++
	id := store.IDAdmin.ID("root", fmt.Sprintf("key-%d", r.keys))
	record := store.TransitionRecord{ID: id, Kind: m.kind, Actor: "root", Target: m.target, Digest: "digest of " + id}
	if m.expected != 0 {
		record.Expected = number(m.expected)
	}
	made := &call{move: m, record: record}
	r.calls = append(r.calls, made)
	return made
}

// attempt sends a change whose key holds no answer and judges the answer.
func (r *rig) attempt(t *rapid.T, ctx context.Context, made *call, cut bool) {
	want, down := made.want(made.record.ID), r.c.Current() == nil
	r.turn++
	made.at, made.turn = r.now(), r.turn
	body, status := made.run(ctx, r.c, made.record)
	reason, outcome, holder := reasonOf(body)
	t.Logf("%s %s: %d %s", made.record.ID, made.kind, status, body)
	if status == http.StatusServiceUnavailable {
		if !down && !cut && !r.fault.stops() && !r.lossy {
			t.Fatalf("%s: %d %s without a fault", made.kind, status, body)
		}
		if r.fault == refused && !cut && made.withdraws && want.status == http.StatusOK && r.c.Current() != nil {
			t.Fatalf("%s failed (%s) and what it withdraws is still served", made.kind, body)
		}
		r.shaky = r.shaky || !down && (cut || made.withdraws || r.lossy)
		if !strings.EqualFold(reason, reasonOutcomePending) {
			return
		}
		if (outcome == store.OutcomeCommitted) != (want.status == http.StatusOK) {
			t.Fatalf("%s: %s, want %d %s", made.kind, body, want.status, want.reason)
		}
		r.keep(made, want, want.body)
		made.pending = true
		return
	}
	if want.pruned != "" && reason == want.pruned {
		want = refuse(http.StatusConflict, want.pruned)
		if reason == reasonNotFound {
			want.status = http.StatusNotFound
		}
	}
	switch {
	case down:
		t.Fatalf("%s: %d %s while no policy is served", made.kind, status, body)
	case r.fault == refused && !want.unstored:
		t.Fatalf("%s: %d %s though the database refused the write", made.kind, status, body)
	case status != want.status || !strings.EqualFold(reason, want.reason) || holder != want.holder && want.holder != 0:
		t.Fatalf("%s: %d %s, want %d %s", made.kind, status, body, want.status, want.reason)
	case status == http.StatusOK && blank(body, status) != want.body:
		t.Fatalf("%s: %s, want %s", made.kind, body, want.body)
	case want.unstored:
		return
	}
	r.keep(made, want, body)
	made.pending = r.fault == unreceipted || r.fault == full || r.lossy
}

// keep notes the answer to a change and does it in the model.
func (r *rig) keep(made *call, want verdict, body string) {
	made.stored, made.body, made.status, made.reason, made.version = true, body, want.status, want.reason, want.version
	if want.status == http.StatusOK {
		want.apply()
		if made.kind == store.KindActivate || made.kind == store.KindCreate {
			r.lead = max(r.lead, r.wall)
		}
	}
}

// repeat sends a change again and expects its first answer.
func (r *rig) repeat(t *rapid.T, ctx context.Context, made *call, cut bool) {
	down := r.c.Current() == nil
	body, status := made.run(ctx, r.c, made.record)
	reason, outcome, _ := reasonOf(body)
	t.Logf("%s again: %d %s", made.record.ID, status, body)
	if status == http.StatusServiceUnavailable {
		pending := made.pending && strings.EqualFold(reason, reasonOutcomePending) && (outcome == store.OutcomeCommitted) == (made.status == http.StatusOK)
		if !down && !cut && !pending {
			t.Fatalf("%s again: %d %s, first %d %s", made.kind, status, body, made.status, made.body)
		}
		return
	}
	same := status == made.status && strings.EqualFold(reason, made.reason) && (made.body == "" || blank(body, status) == blank(made.body, status))
	if !same || !made.restarted && !made.pending && status == http.StatusOK && body != made.body {
		t.Fatalf("%s again: %d %s, first %d %s", made.kind, status, body, made.status, made.body)
	}
	if status != http.StatusOK {
		return
	}
	first, second := outcomeOf(made.body).Generation, outcomeOf(body).Generation
	if first != "" && second != "" && first != second {
		t.Fatalf("%s again names generation %s, first %s", made.kind, second, first)
	}
}

// send is attempt or repeat, as the key needs.
func (r *rig) send(t *rapid.T, ctx context.Context, made *call, cut bool) {
	if made.stored {
		r.repeat(t, ctx, made, cut)
		return
	}
	r.attempt(t, ctx, made, cut)
}

func (r *rig) change(t *rapid.T) { r.attempt(t, r.ctx, r.pick(t), false) }

// earlier draws a change made before.
func (r *rig) earlier(t *rapid.T) *call {
	if len(r.calls) == 0 {
		t.Skip("no change yet")
	}
	return r.calls[len(r.calls)-1-rapid.IntRange(0, len(r.calls)-1).Draw(t, "ago")]
}

func (r *rig) again(t *rapid.T) { r.send(t, r.ctx, r.earlier(t), false) }

// reuse sends another request under a key that holds an answer.
func (r *rig) reuse(t *rapid.T) {
	made := r.earlier(t)
	if !made.stored || r.c.Current() == nil {
		t.Skip("no stored answer to reuse")
	}
	other := made.record
	other.Digest = "digest of another request"
	body, status := made.run(r.ctx, r.c, other)
	if reason, _, _ := reasonOf(body); status != http.StatusUnprocessableEntity || !strings.EqualFold(reason, reasonIDReused) {
		t.Fatalf("another request under the key of %s: %d %s", made.kind, status, body)
	}
}

// cancel sends a change whose request ends at a drawn look at its context.
func (r *rig) cancel(t *rapid.T) {
	made := r.pick(t)
	if rapid.Bool().Draw(t, "old") {
		made = r.earlier(t)
	}
	left := rapid.IntRange(0, 40).Draw(t, "looks")
	ctx, end := context.WithCancel(r.ctx)
	defer end()
	r.send(t, probed{ctx, func() {
		if left == 0 {
			end()
		}
		left--
	}}, made, true)
}

// crash makes a change, takes the files as they are at a drawn moment of it,
// starts a gateway on them and sends the change again.
func (r *rig) crash(t *rapid.T) {
	if r.fault != healthy || r.c.Current() == nil || time.Now().Add(r.wall).Before(r.high.Add(-store.ClockTolerance)) {
		t.Skip("the gateway serves no policy, or would not after a start")
	}
	made, left := r.pick(t), rapid.IntRange(0, 60).Draw(t, "looks")
	next := filepath.Join(r.base, fmt.Sprint(r.keys))
	taken := false
	take := func() {
		taken = true
		if err := r.image(next); err != nil {
			t.Fatal(err)
		}
	}
	r.probe = func() {
		if left == 0 && !taken {
			take()
		}
		left--
	}
	defer func() { r.probe = nil }()
	r.attempt(t, probed{r.ctx, r.look}, made, false)
	r.probe = nil
	if !taken {
		take()
	}
	if err := r.c.Stop(); err != nil && !r.lossy {
		t.Fatalf("stop: %v", err)
	}
	if err := os.RemoveAll(r.dir); err != nil {
		t.Fatal(err)
	}
	r.dir = next
	if err := r.open(); err != nil {
		t.Fatalf("start after a crash: %v", err)
	}
	r.reopened()
	r.send(t, r.ctx, made, false)
}

// reopened notes what a start changes for the answers kept.
func (r *rig) reopened() {
	for _, made := range r.calls {
		made.restarted, made.pending = true, false
	}
}
