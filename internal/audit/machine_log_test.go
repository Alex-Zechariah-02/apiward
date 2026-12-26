// The state machine of the log: records, rotations, archiving, evictions, faults,
// stops and crashes, with its archive in place.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

// TestLogMachine checks that each acknowledged record stays in one place until a
// recorded eviction, in order and verifiable, and that the log's health is true.
func TestLogMachine(t *testing.T) {
	t.Parallel()
	machine(t, []string{"audit"}, true, func(r *rig) map[string]func(*rapid.T) {
		steps := r.steps()
		steps["change when full"] = r.toggle
		steps["move files away"] = r.take
		return steps
	})
}

// toggle restarts the log with the other setting for a full folder.
func (r *rig) toggle(t *rapid.T) {
	u := r.units[0]
	u.stop(t)
	u.fold(t, u.look(t))
	if u.evicts() {
		u.s.WhenFull = FullRefuse
	} else {
		u.s.WhenFull = FullEvict
	}
	u.open(t)
}

// take moves every archived file away, as the operator of a log that keeps every
// file does.
func (r *rig) take(t *rapid.T) {
	u := r.units[0]
	if u.evicts() {
		t.Skip("the log evicts its files")
	}
	disk := r.folder(r.paths[u.path])
	entries, err := os.ReadDir(disk)
	if err := errors.Join(err, os.MkdirAll(u.vault(), 0o700)); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == identityFile {
			continue
		}
		if err := os.Rename(filepath.Join(disk, entry.Name()), filepath.Join(u.vault(), entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	r.wait(t)
}
