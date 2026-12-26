// The stops of the state machine tests: a clean one, a crash at a drawn moment
// and what a power cut can leave in the folders.

package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"time"

	"pgregory.net/rapid"
)

// restart stops the logs cleanly, lets time pass and starts them.
func (r *rig) restart(t *rapid.T) {
	u := r.pick(t)
	u.stop(t)
	r.gap(t)
	u.open(t)
}

// gap lets time pass while a log is stopped.
func (r *rig) gap(t *rapid.T) {
	r.sleep(t, rapid.SampledFrom([]time.Duration{time.Millisecond, time.Minute, 3 * outcomeLimit}).Draw(t, "off"))
}

// crash starts the logs on the files as they are at a drawn moment.
func (r *rig) crash(t *rapid.T) {
	u, next := r.pick(t), r.next()
	var failure error
	taken := false
	take := func() {
		taken = true
		failure = r.image(next)
	}
	// The archiver works on the file before while a checkpoint is signed. A snapshot
	// keeps it from removing files, so the image holds each one.
	held := func() {
		err := u.log.Snapshot(r.ctx, func(s Snapshot) error {
			take()
			return s.Active.Close()
		})
		failure = errors.Join(failure, err)
	}
	first := len(u.entries)
	point := rapid.SampledFrom([]string{"now", "new file", "checkpoint"}).Draw(t, "moment")
	if point == "new file" {
		u.valve.at(take)
	} else if point == "checkpoint" {
		u.signed = held
	}
	for range 6 {
		if point == "now" || taken {
			break
		}
		first = len(u.entries)
		if u.give(t, RequestAdmitted, largest) != nil {
			break
		}
	}
	if !taken {
		u.valve.at(nil)
		u.signed = nil
		first = len(u.entries)
		take()
	}
	if failure != nil {
		t.Fatal(failure)
	}
	r.revert(t, next)
	for _, other := range r.units {
		from := len(other.entries)
		if other == u {
			from = first
		}
		other.crashed(from)
		other.scar(t)
	}
	r.gap(t)
	for _, other := range r.units {
		other.open(t)
	}
}

// scar adds what a power cut can leave: a record written in part, and a file that
// was archived back in its folder.
func (u *unit) scar(t *rapid.T) {
	v := u.look(t)
	u.fold(t, v)
	for name := range u.evicted {
		// The crash can have come between the record and the deletion.
		u.again[name] = u.again[name] || v[name] != nil
	}
	if rapid.Bool().Draw(t, "torn") {
		var data []byte
		if active := v[u.name+".log"]; active != nil {
			data = active.data
		}
		part := []byte(`{"schema":9,"event_id":"0123456789abcdef-1","kind":"request.admitted"`)
		data = append(bytes.Clone(data), part[:rapid.IntRange(1, len(part)).Draw(t, "bytes")]...)
		if err := os.WriteFile(u.active(), data, 0o600); err != nil {
			t.Fatal(err)
		}
		u.torn++
	}
	n := u.r.paths[u.path]
	if n < 0 || !u.owns() || !rapid.Bool().Draw(t, "back") {
		return
	}
	if archived, _ := v.in(u.r.label(n)); len(archived) > 0 {
		name := archived[len(archived)-1]
		if _, near := v[name].places[placeLive]; near {
			return
		}
		if err := os.WriteFile(filepath.Join(u.live, name), v[name].data, 0o600); err != nil {
			t.Fatal(err)
		}
		u.again[name] = true
	}
}

// finish ends every fault, starts each log again and checks what is left.
func (r *rig) finish(t *rapid.T) {
	for _, u := range r.units {
		u.heal(t)
	}
	r.check(t)
	for _, u := range r.units {
		u.stop(t)
		clear(u.read) // the last look reads every file again
		u.open(t)
	}
	r.check(t)
	r.wait(t)
	r.check(t)
}
