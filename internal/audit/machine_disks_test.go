// The archive disks of the state machine tests, by docs/logs.md: which disk is at each
// archive path, the ID that it holds, and the one that a log takes for its own.

package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"pgregory.net/rapid"
)

// disk is one disk for an archive. Its number stays its name in the folders.
type disk struct {
	// id is the ID that it was given, 0 for none; a copy of a disk has the same.
	id int
	// torn is set while its ID file holds no ID; text is what the file held.
	torn bool
	text string
	// print is what the disk held after the last step, "" once a step changed it.
	print string
}

// valid is the ID that the disk shows.
func (d *disk) valid() int {
	if d.torn {
		return 0
	}
	return d.id
}

// disks is the disks of a sequence and the two archive paths. A path holds the
// number of a disk, -1 where the folder is missing.
type disks struct {
	base  string
	all   []*disk
	paths [2]int
	ids   int
	// copied is set once a disk was copied: the copy keeps files that go later.
	copied bool
}

func newDisks(base string) *disks { return &disks{base: base, paths: [2]int{-1, -1}} }

// path is the archive path at.
func (d *disks) path(at int) string { return filepath.Join(d.base, fmt.Sprintf("archive-%d", at)) }

// folder is where disk n is now.
func (d *disks) folder(n int) string {
	for at, held := range d.paths {
		if held == n {
			return d.path(at)
		}
	}
	return filepath.Join(d.base, fmt.Sprintf("disk-%d", n))
}

// label names disk n in a view.
func (d *disks) label(n int) string { return fmt.Sprintf("disk %d", n) }

// add makes an empty disk.
func (d *disks) add(t *rapid.T) int {
	n := len(d.all)
	if err := os.MkdirAll(d.folder(n), 0o700); err != nil {
		t.Fatal(err)
	}
	d.all = append(d.all, &disk{})
	return n
}

// eject takes the disk off a path, which is then missing.
func (d *disks) eject(t *rapid.T, at int) {
	n := d.paths[at]
	if n < 0 {
		return
	}
	d.paths[at] = -1
	if err := os.Rename(d.path(at), d.folder(n)); err != nil {
		t.Fatal(err)
	}
}

// insert puts disk n at a path.
func (d *disks) insert(t *rapid.T, at, n int) {
	d.eject(t, at)
	from := d.folder(n)
	d.paths[at] = n
	if err := os.Rename(from, d.path(at)); err != nil {
		t.Fatal(err)
	}
}

// print names every file of disk n with its size.
func (d *disks) print(t *rapid.T, n int) string {
	entries, err := os.ReadDir(d.folder(n))
	if err != nil {
		t.Fatal(err)
	}
	print := "files"
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		print += fmt.Sprintf(" %s:%d", entry.Name(), info.Size())
	}
	return print
}

// free lists the disks that are at no path.
func (d *disks) free() []int {
	var free []int
	for n := range d.all {
		if n != d.paths[0] && n != d.paths[1] {
			free = append(free, n)
		}
	}
	return free
}

// tie is the archive that a log's own folder names; id 0 names none.
type tie struct{ path, id int }

// claim does in the model what a start does: a log that names no archive, or
// another path, adopts the folder at its path, which gets an ID when it shows none.
func (u *unit) claim(t *rapid.T) {
	d := u.r.disks
	defer func() { u.run = u.tie.id }()
	if u.tie.id != 0 && u.tie.path == u.path {
		return
	}
	if d.paths[u.path] < 0 {
		d.insert(t, u.path, d.add(t))
	}
	held := d.all[d.paths[u.path]]
	if held.valid() == 0 {
		d.ids++
		held.id, held.torn, held.print = d.ids, false, ""
	}
	u.tie = tie{path: u.path, id: held.id}
	u.adopted++
}

// owns reports whether the disk at u's path is its archive.
func (u *unit) owns() bool {
	n := u.r.paths[u.path]
	return n >= 0 && u.r.all[n].valid() == u.run
}

func (d *disks) mark(n int) string { return filepath.Join(d.folder(n), identityFile) }

// spoil damages the ID file of a disk, or puts its text back.
func (d *disks) spoil(t *rapid.T, n int) {
	held := d.all[n]
	held.print = ""
	if held.torn {
		if err := os.WriteFile(d.mark(n), []byte(held.text), 0o600); err != nil {
			t.Fatal(err)
		}
		held.torn = false
		return
	}
	data, err := os.ReadFile(d.mark(n))
	if err != nil {
		t.Fatal(err)
	}
	held.torn, held.text = true, string(data)
	switch rapid.SampledFrom([]string{"gone", "empty", "half", "long"}).Draw(t, "damage") {
	case "gone":
		err = os.Remove(d.mark(n))
	case "empty":
		err = os.WriteFile(d.mark(n), nil, 0o600)
	case "half":
		err = os.WriteFile(d.mark(n), data[:len(data)/2], 0o600)
	case "long":
		err = os.WriteFile(d.mark(n), []byte(strings.Repeat(held.text, 9)), 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// clone copies disk n, its ID file included, to a new disk.
func (d *disks) clone(t *rapid.T, n int) {
	made := d.add(t)
	d.copied = true
	entries, err := os.ReadDir(d.folder(n))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(d.folder(n), entry.Name()))
		if err := errors.Join(err, os.WriteFile(filepath.Join(d.folder(made), entry.Name()), data, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	*d.all[made] = *d.all[n]
	d.all[made].print = ""
}
