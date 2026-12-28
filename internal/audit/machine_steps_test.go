// The steps that both state machines share: records, searches, stops, crashes,
// faults of the log's disk and waits.

package audit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"
)

// steps are the actions of a machine.
func (r *rig) steps() map[string]func(*rapid.T) {
	return map[string]func(*rapid.T){
		"commit": r.commit, "commit more": r.commit, "commit a series": r.series, "outcome": r.outcome, "crowd": r.crowd, "cancel": r.cancel,
		"search": r.search, "restart": r.restart, "crash": r.crash, "wait": r.wait, "refuse a write": r.sever, "disk fault": r.block,
	}
}

// pick draws a log.
func (r *rig) pick(t *rapid.T) *unit {
	if len(r.units) == 1 {
		return r.units[0]
	}
	return r.units[rapid.IntRange(0, len(r.units)-1).Draw(t, "log")]
}

// add makes a new record of kind, of about size bytes.
func (u *unit) add(kind string, size int) (*entry, Event) {
	u.r.group++
	e := &entry{id: fmt.Sprintf("%s-%d", u.name, len(u.entries)+1), kind: kind, at: time.Now().UTC(), group: u.r.group, after: u.log.Mark()}
	u.entries = append(u.entries, e)
	event := Event{Kind: kind, RequestID: e.id, Subject: strings.Repeat("s", size)}
	if kind == TransitionCommitted {
		event.Transition = e.id
	}
	return e, event
}

// settle notes the answer to a waited record.
func (e *entry) settle(err error) {
	switch {
	case err == nil:
		e.fate = kept
	case errors.Is(err, ErrTimedOut):
		e.fate = unsure
	default:
		e.fate = refused
	}
}

// give commits one record and judges the answer by the log's own health.
func (u *unit) give(t *rapid.T, kind string, size int) error {
	failed := u.log.Failed()
	e, event := u.add(kind, size)
	err := u.log.Commit(u.r.ctx, event)
	e.settle(err)
	t.Logf("%s %s: %v", e.kind, e.id, err)
	synctest.Wait()
	if err != nil && !failed && !u.stalled {
		v := u.look(t)
		if live, _ := v.in(placeLive); !u.full(live, v) {
			t.Fatalf("%s refused %s without a fault: %v", u.name, e.id, err)
		}
	}
	synctest.Sleep(time.Millisecond) // no two records of one time
	return err
}

// largest is about the size of a record that lets three fill a file.
const largest = 1500

func sizes() []int { return []int{0, 600, largest} }

func (r *rig) commit(t *rapid.T) {
	u := r.pick(t)
	kind := rapid.SampledFrom([]string{RequestAdmitted, TransitionCommitted}).Draw(t, "kind")
	for range rapid.IntRange(1, 3).Draw(t, "records") {
		if u.give(t, kind, rapid.SampledFrom(sizes()).Draw(t, "size")) != nil {
			return
		}
	}
}

// series commits enough records to fill several files.
func (r *rig) series(t *rapid.T) {
	u := r.pick(t)
	for range 8 {
		if u.give(t, TransitionCommitted, largest) != nil {
			return
		}
		u.fold(t, u.look(t))
	}
}

// outcome queues the outcome of an admission that has none.
func (r *rig) outcome(t *rapid.T) {
	u := r.pick(t)
	for _, e := range slices.Backward(u.entries) {
		done := func(other *entry) bool { return other.kind == RequestForwarded && other.id == e.id }
		if e.kind != RequestAdmitted || e.fate != kept || slices.ContainsFunc(u.entries, done) || u.marked[e.id] || slices.Contains(u.owed, e.id) {
			continue
		}
		made, event := u.add(RequestForwarded, 0)
		made.id, made.fate, event.RequestID = e.id, queued, e.id
		u.log.Record(event)
		synctest.Wait()
		return
	}
	t.Skip("no admission waits")
}

// crowd commits records at once, beside a reader.
func (r *rig) crowd(t *rapid.T) {
	u := r.pick(t)
	failed := u.log.Failed()
	count := rapid.IntRange(2, 6).Draw(t, "records")
	answers := make([]error, count)
	made := make([]*entry, count)
	read := make(chan error, 1)
	for i := range count {
		e, event := u.add(TransitionCommitted, 600)
		made[i], e.group = e, r.group
		go func() { answers[i] = u.log.Commit(r.ctx, event) }()
	}
	for _, e := range made {
		e.group = r.group
	}
	go func() {
		_, err := u.log.FindTransitions(r.ctx, map[string]TransitionMatch{made[0].id: {Kind: TransitionCommitted}})
		read <- err
	}()
	synctest.Wait()
	for i, err := range answers {
		made[i].settle(err)
		if err != nil && !failed && !u.stalled && u.evicts() {
			t.Fatalf("%s refused %s without a fault: %v", u.name, made[i].id, err)
		}
	}
	if err := <-read; err != nil && !failed && !u.stalled {
		t.Fatalf("a search beside the writer: %v", err)
	}
	synctest.Sleep(time.Millisecond)
}

// cancel commits a record for a caller that has left.
func (r *rig) cancel(t *rapid.T) {
	u := r.pick(t)
	ctx, end := context.WithCancel(r.ctx)
	end()
	e, event := u.add(TransitionCommitted, 0)
	e.settle(u.log.Commit(ctx, event))
	if _, err := u.log.FindTransitions(ctx, map[string]TransitionMatch{e.id: {Kind: TransitionCommitted}}); err == nil {
		t.Fatal("a search went on after its caller had left")
	}
	synctest.Wait()
	synctest.Sleep(time.Millisecond)
}

// search looks up every transition.
func (r *rig) search(t *rapid.T) {
	u := r.pick(t)
	wanted := map[string]TransitionMatch{}
	marked := rapid.Bool().Draw(t, "marks")
	for _, e := range u.entries {
		if e.kind == TransitionCommitted {
			match := TransitionMatch{Kind: e.kind}
			if marked {
				match.After = e.after
			}
			wanted[e.id] = match
		}
	}
	traces, err := u.log.FindTransitions(r.ctx, wanted)
	if err != nil {
		if u.log.Failed() {
			return
		}
		t.Fatalf("searching: %v", err)
	}
	v := u.look(t)
	near := map[string]bool{}
	for _, name := range u.atHand(v, u.owns()) {
		end, replaced := u.ends[name]
		for _, record := range v[name].lines {
			if !replaced || record.start < end {
				near[record.key()] = true
			}
		}
	}
	for _, e := range u.entries {
		trace, asked := traces[e.id]
		if !asked || e.kind != TransitionCommitted || u.log.Failed() {
			continue
		}
		explained, _ := u.evictedFor(e)
		switch {
		case near[e.key()] != (trace == TraceFound):
			u.fail(t, v, "the search says %d of %s, which is at hand: %t, after %v", trace, e.id, near[e.key()], wanted[e.id].After)
		case trace == TraceAbsent && e.fate == kept && !explained && !u.owns():
			t.Fatalf("the search calls %s absent while the archive that has it is away", e.id)
		}
	}
}

// sleep lets time pass and looks at the folders each minute: an idle log writes
// checkpoints, which can rotate and evict files.
func (r *rig) sleep(t *rapid.T, left time.Duration) {
	for left > 0 {
		part := min(left, CheckpointInterval)
		synctest.Sleep(part)
		synctest.Wait()
		for _, u := range r.units {
			u.fold(t, u.look(t))
		}
		left -= part
	}
}

// wait lets the archiver pass, then judges what the logs report.
func (r *rig) wait(t *rapid.T) {
	r.sleep(t, rapid.SampledFrom([]time.Duration{archiveCheck, 2 * time.Minute}).Draw(t, "time")+2*spaceRetry)
	for _, u := range r.units {
		if !u.stalled {
			u.settled(t)
		}
	}
}

// sever makes the write of one record fail.
func (r *rig) sever(t *rapid.T) {
	u := r.pick(t)
	if u.log.Failed() || u.stalled {
		t.Skip("the log refuses records")
	}
	if err := u.valve.cut(); err != nil {
		t.Fatal(err)
	}
	u.stalled = true
	if rapid.Bool().Draw(t, "waited for") {
		if u.give(t, TransitionCommitted, 0) == nil {
			t.Fatal("a record was acknowledged that no file took")
		}
	} else {
		e, event := u.add(RequestPreflight, 0)
		e.fate = queued
		u.log.Record(event)
		synctest.Wait()
	}
	u.stalled = false
}

// heal ends the fault of u's disk.
func (u *unit) heal(t *rapid.T) {
	u.stalled = false
	u.valve.set(nil)
	if err := os.Remove(u.r.armed); u.r.armed != "" && err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

// block lets the log's disk take no new file, or ends that.
func (r *rig) block(t *rapid.T) {
	u := r.pick(t)
	if u.stalled {
		u.heal(t)
		return
	}
	u.stalled = true
	if r.armed != "" {
		if err := os.WriteFile(r.armed, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	switch rapid.SampledFrom([]string{"no space", "no permission", "no write"}).Draw(t, "fault") {
	case "no space":
		u.valve.set(diskFullError())
	case "no permission":
		u.valve.set(os.ErrPermission)
	case "no write":
		u.valve.silence()
	}
}
