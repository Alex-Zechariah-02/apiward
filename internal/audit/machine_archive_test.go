// The state machine of the archive: two logs with one archive folder, whose disks
// go, come back, are swapped, copied and damaged.

package audit

import (
	"os"
	"testing"

	"pgregory.net/rapid"
)

// TestArchiveMachine checks that a log uses only the archive that is its own, that
// it says when that one is away, and that two logs keep out of each other's way.
// The clock is not set back here: a log whose archive is replaced meanwhile can know
// none of the names that it used, and gives one of them again.
func TestArchiveMachine(t *testing.T) {
	t.Parallel()
	machine(t, []string{"audit", "guard"}, false, func(r *rig) map[string]func(*rapid.T) {
		steps := r.steps()
		steps["disconnect"] = r.disconnect
		steps["connect"] = r.connect
		steps["damage"] = r.damage
		steps["copy the disk"] = r.duplicate
		steps["forget the archive"] = r.forget
		steps["change the path"] = r.move
		return steps
	})
}

// at draws one of the two archive paths.
func (r *rig) at(t *rapid.T) int { return rapid.IntRange(0, len(r.paths)-1).Draw(t, "path") }

func (r *rig) disconnect(t *rapid.T) {
	at := r.at(t)
	if r.paths[at] < 0 {
		t.Skip("no disk is there")
	}
	r.eject(t, at)
}

// connect puts a disk at a path: one that was there before, or an empty folder, as
// the mount point of a disconnected disk is.
func (r *rig) connect(t *rapid.T) {
	at, choices := r.at(t), append(r.free(), -1)
	n := rapid.SampledFrom(choices).Draw(t, "disk")
	if n < 0 {
		n = r.add(t)
	}
	r.insert(t, at, n)
}

func (r *rig) damage(t *rapid.T) {
	at := r.at(t)
	if n := r.paths[at]; n >= 0 && r.all[n].id != 0 {
		r.spoil(t, n)
		return
	}
	t.Skip("no ID file is there")
}

func (r *rig) duplicate(t *rapid.T) {
	at := r.at(t)
	if r.paths[at] < 0 {
		t.Skip("no disk is there")
	}
	r.clone(t, r.paths[at])
}

// forget deletes the file that names the log's archive: it counts at the next start.
func (r *rig) forget(t *rapid.T) {
	u := r.pick(t)
	if u.tie.id == 0 {
		t.Skip("the log names no archive")
	}
	if err := os.Remove(ArchiveFile(u.active())); err != nil {
		t.Fatal(err)
	}
	u.tie = tie{}
}

// move restarts a log with the other archive path.
func (r *rig) move(t *rapid.T) {
	u := r.pick(t)
	u.stop(t)
	u.path = 1 - u.path
	u.open(t)
}
