// What must hold after each step of the state machine tests.

package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing/synctest"

	"pgregory.net/rapid"
)

// check compares each log and its folders with the model.
func (r *rig) check(t *rapid.T) {
	r.group++
	for _, u := range r.units {
		synctest.Wait()
		if u.valve.looped() {
			t.Fatalf("%s makes new files without a pause", u.name)
		}
		if !u.stalled && u.log.Failed() && u.evicts() {
			synctest.Sleep(spaceRetry)
			synctest.Wait()
			if u.log.Failed() {
				t.Fatalf("%s still refuses records a second after its disk works again", u.name)
			}
		}
		v := u.look(t)
		u.fold(t, v)
		u.files(t, v)
		u.records(t, v)
		u.listing(t, v)
		u.oldest(t, v)
		u.last, u.disk = v, r.paths[u.path]
	}
	r.unowned(t)
}

// unowned checks that nothing changes on a disk that no log owns, and that no log
// makes the folder of a disk that is away.
func (r *rig) unowned(t *rapid.T) {
	for at, n := range r.paths {
		if _, err := os.Lstat(r.path(at)); n < 0 && !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the missing folder %s was made (%v)", r.path(at), err)
		}
	}
	for n, held := range r.all {
		owned := slices.ContainsFunc(r.units, func(u *unit) bool { return r.paths[u.path] == n && u.owns() })
		print := r.print(t, n)
		if !owned && held.print != "" && held.print != print {
			t.Fatalf("disk %d, which no log owns, held %s and now holds %s", n, held.print, print)
		}
		held.print = print
	}
}

// fold takes in the log's own records, which count also once their file is gone.
func (u *unit) fold(t *rapid.T, v view) {
	for name, file := range v {
		if !file.active() {
			sum := sha256.Sum256(file.data)
			digest := hex.EncodeToString(sum[:])
			if known := u.seen[name]; known != "" && known != digest {
				u.fail(t, v, "the rotated file %s changed", name)
			}
			u.seen[name] = digest
		}
		for _, record := range file.lines {
			if record.Kind == KindRecovered && record.Reason != "" && record.File != "" {
				u.ends[record.File] = record.Offset
			}
		}
	}
	given := map[string]*entry{}
	for _, e := range u.entries {
		given[e.key()] = e
	}
	for name, file := range v {
		end, replaced := u.ends[name]
		for _, record := range file.lines {
			if replaced && record.start >= end {
				u.disown(name, record, given[record.key()])
			} else {
				u.own(t, v, name, record, given[record.key()])
			}
		}
	}
	for name := range u.evicted {
		u.blind = u.blind || u.seen[name] == ""
	}
}

// own notes what a record in the file name says; e is what the sequence gave, or nil.
func (u *unit) own(t *rapid.T, v view, name string, record line, e *entry) {
	if e != nil && !v[name].active() {
		e.file = name
	}
	switch record.Kind {
	case KindEvicted:
		if _, known := u.evicted[record.File]; !known && !u.evicts() {
			u.fail(t, v, "the file %s was evicted although the log keeps every file", record.File)
		}
		u.evicted[record.File] = record
	case "audit.loss":
		// While the log is down its new file holds nothing synced.
		if !v[name].active() || u.log == nil || u.log.Closed() || !u.log.Failed() {
			u.losses[record.ID] = record.Lost
		}
	}
}

// disown takes back a record that stands after the last sync of a replaced file: the
// log does not hold it, and writes what it still has to say again.
func (u *unit) disown(name string, record line, e *entry) {
	if e != nil && e.file == name {
		e.file = ""
	}
	delete(u.losses, record.ID)
	if u.evicted[record.File].ID == record.ID {
		delete(u.evicted, record.File)
	}
}

// files checks that each file is somewhere or was evicted, and nowhere twice.
func (u *unit) files(t *rapid.T, v view) {
	parts := 0
	for _, file := range v {
		parts += len(file.broken)
	}
	if parts > u.torn {
		u.fail(t, v, "%s holds %d broken records, want at most the %d that crashes left", u.name, parts, u.torn)
	}
	for name := range u.seen {
		record, evicted := u.evicted[name]
		held := v[name] != nil
		switch {
		case !held && !evicted && !u.hidden(name):
			u.fail(t, v, "the file %s is gone without a record", name)
		case held && evicted && !u.judged[name] && !u.again[name] && !u.elsewhere(v[name], record.Target):
			u.fail(t, v, "the file %s is still there after the record of its eviction", name)
		}
	}
}

// elsewhere reports whether file is in no place that an eviction from target in
// this step reached: a copied disk, or one that is away, keeps its files.
func (u *unit) elsewhere(file *text, target string) bool {
	if target == placeLive {
		_, near := file.places[placeLive]
		return !near
	}
	n := u.r.paths[u.path]
	if n < 0 || n != u.disk || !u.owns() {
		return true
	}
	_, near := file.places[u.r.label(n)]
	return !near
}

// records checks each record that the log was given.
func (u *unit) records(t *rapid.T, v view) {
	found := map[string]int{}
	unknown := map[string]int{}
	ids := map[string]bool{}
	where := map[string]string{}
	for name, file := range v {
		end, replaced := u.ends[name]
		for _, record := range file.lines {
			if replaced && record.start >= end {
				continue // after the last sync: not of the log
			}
			if ids[record.ID] {
				u.fail(t, v, "two records have the ID %s", record.ID)
			}
			ids[record.ID] = true
			if record.Kind == RequestUnknown {
				unknown[record.RequestID]++
			}
			key := record.key()
			found[key]++
			where[key] = name
		}
	}
	var lost, hazy uint64
	u.gap, u.vague = false, false
	for _, e := range u.entries {
		n := found[e.key()]
		explained, certain := u.evictedFor(e)
		// The outcome of a change that this run could not save is owed at its stop.
		if e.kind == TransitionCommitted && !e.after.IsZero() {
			u.gap = u.gap || e.fate == refused && n == 0 && !explained
			u.vague = u.vague || e.fate == refused || e.fate == unsure
		}
		switch {
		case n > 1:
			u.fail(t, v, "%s is there %d times", e.key(), n)
		case n == 0 && e.fate == kept && !explained:
			u.fail(t, v, "%s was acknowledged and is gone", e.key())
		case n > 0 && e.fate == refused && !u.log.Failed():
			u.fail(t, v, "%s was refused and is in %s", e.key(), where[e.key()])
		case n == 0 && e.fate == queued && !explained:
			lost++
			u.gap = u.gap || e.kind == RequestForwarded
		case n == 0 && e.fate == queued && !certain:
			hazy++
			u.vague = u.vague || e.kind == RequestForwarded
		}
	}
	if u.blind || u.stalled || u.log.Failed() {
		u.gap, u.vague = false, u.gap || u.vague
	}
	for id, n := range unknown {
		if n > max(u.may[id], 1) || found[RequestForwarded+" "+id] > 0 && !u.away[id] {
			u.fail(t, v, "%s is unknown %d times, and its outcome is there %d times", id, n, found[RequestForwarded+" "+id])
		}
	}
	u.answers(t, unknown)
	counted := u.log.Lost() + u.lossSum() - u.base
	if !u.blind && !u.stalled && !u.log.Failed() && (counted < lost || counted > lost+hazy) {
		u.fail(t, v, "%s counts %d lost records, want %d to %d", u.name, counted, lost, lost+hazy)
	}
	u.order(t, v)
}

// lossSum is what the loss records count.
func (u *unit) lossSum() (sum uint64) {
	for _, n := range u.losses {
		sum += n
	}
	return sum
}

// answers checks that a start marked the admissions it had to, and no other.
func (u *unit) answers(t *rapid.T, unknown map[string]int) {
	if u.log.Failed() {
		return
	}
	// A file evicted since then can have held the mark.
	gone := len(u.evicted) > len(u.judged)
	for _, id := range u.owed {
		if unknown[id] == 0 && !gone {
			t.Fatalf("the start did not mark %s, which has no outcome", id)
		}
	}
	for id := range unknown {
		if u.may[id] == 0 {
			t.Fatalf("the start marked %s, which it had not to", id)
		}
		u.marked[id] = true
	}
	u.owed = nil
}

// order checks that the files, by name, hold the records in the order given.
func (u *unit) order(t *rapid.T, v view) {
	groups := map[string]int{}
	for _, e := range u.entries {
		groups[e.key()] = e.group
	}
	newest, before := 0, line{}
	for _, name := range append(v.names(), u.name+".log") {
		for i, record := range v[name].lines {
			if group, given := groups[record.key()]; given {
				if group < newest {
					u.fail(t, v, "%s in %s stands after a record of a later step", record.RequestID, name)
				}
				newest = group
			}
			if i > 0 && boot(record) == boot(before) && record.Seq != before.Seq+1 {
				u.fail(t, v, "%s holds record %d after %d", name, record.Seq, before.Seq)
			}
			before = record
		}
	}
}

func boot(record line) string {
	run, _, _ := strings.Cut(record.ID, "-")
	return run
}
