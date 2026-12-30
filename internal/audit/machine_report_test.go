// What the logs of the state machine tests report, against their folders: the
// listing, the chain, the bounds and the state of the archive.

package audit

import (
	"crypto"
	"maps"
	"os"
	"slices"
	"strings"
	"testing/synctest"

	"pgregory.net/rapid"
)

// listing checks what a reader of the running log gets.
func (u *unit) listing(t *rapid.T, v view) {
	want := u.atHand(v, u.owns())
	var got, paths []string
	err := u.log.Snapshot(u.r.ctx, func(s Snapshot) error {
		for _, f := range s.Files {
			got = append(got, f.Plain())
			paths = append(paths, f.Path())
		}
		if name := u.unmarked(v, want, s.Evicted); name != "" {
			u.fail(t, v, "%s was evicted from the log folder before older files and has no tombstone", name)
		}
		if away := s.Unlisted != nil; away == u.owns() {
			u.fail(t, v, "%s says that its archive is away: %t (%v)", u.name, away, s.Unlisted)
		}
		if s.Active == nil {
			return nil
		}
		paths = append(paths, u.active())
		return s.Active.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	if got = append(got, u.name+".log"); !slices.Equal(got, want) {
		u.fail(t, v, "%s lists %v, want %v", u.name, got, want)
	}
	report, err := VerifyChain(paths, map[string]crypto.PublicKey{keyName: key().Public()})
	if err != nil {
		t.Fatal(err)
	}
	unsigned, evicted := signatures(v, want)
	gap := broken(v, want)
	for _, name := range report.Missing {
		if slices.Contains(want, name) || !gap && v[name] == nil && evicted[name] {
			u.fail(t, v, "%s: the verification misses %s", u.name, name)
		}
	}
	if gap {
		return
	}
	for _, problem := range report.Problems {
		if !slices.ContainsFunc(unsigned, func(want string) bool { return strings.Contains(problem, want) }) {
			u.fail(t, v, "%s: the verification reports %s", u.name, problem)
		}
	}
	if len(report.Problems) != len(unsigned) {
		u.fail(t, v, "%s: the verification reports %v, want one problem for each gap in %v", u.name, report.Problems, unsigned)
	}
}

// unmarked is a file evicted from the log folder that no tombstone names although
// older ones are at hand or may be in the archive that is away, or "". A log that has
// had one archive, never copied, knows of each.
func (u *unit) unmarked(v view, files []string, evicted map[string]bool) string {
	if u.adopted != 1 || u.r.copied {
		return ""
	}
	for i, name := range files {
		lines := v[name].lines
		if len(lines) == 0 || precursor(lines[0]) == "" {
			continue
		}
		// The oldest file at hand has older ones only in an archive that is away.
		if i == 0 && u.owns() || i > 0 && lines[0].File == files[i-1] {
			continue
		}
		gone := lines[0].File
		if record, known := u.evicted[gone]; known && record.Target == placeLive && v[gone] == nil && !evicted[gone] {
			return gone
		}
	}
	return ""
}

// broken reports whether files lack one between two others, as when it is in another
// place, or was evicted while the older ones were away: the verification then
// starts again at the next signed checkpoint, which this model does not work out.
func broken(v view, files []string) bool {
	for i, name := range files[1:] {
		lines := v[name].lines
		if len(lines) == 0 {
			continue
		}
		if older := precursor(lines[0]); older != "" && older != files[i] {
			return true
		}
	}
	return false
}

// precursor is the file that first, the first record of a file, names as the one
// before it, or "": a replacement names there the file that it replaced.
func precursor(first line) string {
	if first.Kind == KindRotated || first.Kind == KindRecovered && (first.Reason == reasonSync || first.Reason == reasonRotation) {
		return first.File
	}
	return ""
}

// signatures lists the runs in files that hold no signed checkpoint, and the files
// whose eviction a checkpoint covers: the verification must know the others (docs/logs.md).
func signatures(v view, files []string) (unsigned []string, evicted map[string]bool) {
	evicted = map[string]bool{}
	var run string
	var open, chained []string
	var recoveries, unsignedRanges []string
	absent := map[string]bool{}
	signed := true
	for _, name := range files {
		if len(v[name].data) == 0 {
			continue
		}
		if first := v[name].broken; len(first) > 0 && first[0] == 0 {
			unsigned = append(unsigned, "run unknown has no verifiable checkpoint") // a crash left a part of a run's first record
		}
		break
	}
	for _, name := range files {
		for _, record := range retained(v, files, name) {
			if boot(record) != run {
				if !signed {
					unsignedRanges = []string{"run " + run + " has no verifiable checkpoint"}
				}
				unsigned = append(unsigned, unsignedRanges...)
				recoveries, unsignedRanges = nil, nil
				run, open, chained, signed = boot(record), nil, nil, false
			}
			switch record.Kind {
			case KindRecovered:
				if record.File == "" || record.Reason != reasonSync && record.Reason != reasonRotation {
					continue
				}
				if !slices.Contains(files, record.File) {
					absent[record.File] = true
				} else if int64(len(v[record.File].data)) > record.Offset {
					recoveries = append(recoveries, "no verified checkpoint covers the recovery of "+record.File)
				}
			case KindEvicted:
				open = append(open, record.File)
			case KindChain:
				unsignedRanges = append(unsignedRanges, recoveries...)
				recoveries = nil
				chained, open = append(chained, open...), nil
			case KindCheckpoint:
				signed = true
				unsignedRanges = nil
				for _, covered := range chained {
					evicted[covered] = true
				}
			}
		}
	}
	if !signed {
		unsignedRanges = []string{"run " + run + " has no verifiable checkpoint"}
	}
	for name := range absent {
		// The files at hand can be a part of a log: a file from before them is not missed.
		if first := files[0]; !evicted[name] && strings.HasPrefix(first, strings.SplitAfter(name, "-")[0]) && name > first {
			unsigned = append(unsigned, name+": offset ")
		}
	}
	return append(unsigned, unsignedRanges...), evicted
}

// settled checks, after a pass of the archiver, the bounds and what the log
// reports about its folders.
func (u *unit) settled(t *rapid.T) {
	v := u.look(t)
	u.fold(t, v)
	state, _ := u.log.Archive()
	live, bytes := v.in(placeLive)
	if state.Usable != u.owns() {
		u.fail(t, v, "%s says that its archive is usable: %t, want %t", u.name, state.Usable, u.owns())
	}
	if int(state.Waiting) != len(live) {
		u.fail(t, v, "%s says that %d files wait, want %d", u.name, state.Waiting, len(live))
	}
	if u.owns() {
		_, stored := v.in(u.r.label(u.r.paths[u.path]))
		if state.Bytes != stored {
			u.fail(t, v, "%s counts %d archived bytes, want %d", u.name, state.Bytes, stored)
		}
		// A log that keeps every file keeps also what was there when it started.
		if _, before := u.last.in(u.r.label(u.r.paths[u.path])); stored > u.s.ArchiveBytes && (u.evicts() || stored > before) {
			u.fail(t, v, "the archive of %s holds %d bytes, more than %d", u.name, stored, u.s.ArchiveBytes)
		}
		if u.evicts() && len(live) > 0 {
			u.fail(t, v, "%s left %v in its folder although its archive works", u.name, live)
		}
	}
	size := v[u.name+".log"].places[placeActive]
	used, budget := u.log.Budget()
	if _, _, files, _ := u.log.Usage(); int(files) != len(live)+1 {
		u.fail(t, v, "%s counts %d files, want %d", u.name, files, len(live)+1)
	}
	if logical := int64(len(v[u.name+".log"].data)); used != bytes+logical || size < logical {
		u.fail(t, v, "%s counts %d bytes, want %d", u.name, used, bytes+logical)
	}
	if u.log.Failed() && !u.full(live, v) {
		u.fail(t, v, "%s refuses records although %v leave room", u.name, live)
	}
	if u.evicts() && used > budget {
		// A checkpoint since the last pass can have made the active file larger.
		synctest.Sleep(archiveCheck)
		synctest.Wait()
		used, _ = u.log.Budget()
	}
	if u.evicts() && used > budget {
		u.fail(t, v, "the folder of %s holds %d bytes, more than %d", u.name, used, budget)
	}
	var held int64
	for _, name := range []string{reserveName(u.active()), evictReserveName(u.active())} {
		if info, err := os.Lstat(name); err == nil {
			held += info.Size()
		}
	}
	if state.Reserve != held {
		u.fail(t, v, "%s counts a reserve of %d bytes, want %d", u.name, state.Reserve, held)
	}
}

// full reports whether a log that keeps every file has no room for another one:
// each rotated file takes at most one file's size, and two more must fit.
func (u *unit) full(live []string, v view) bool {
	var room int64
	for _, name := range live {
		room += min(v[name].places[placeLive], u.s.MaxBytes)
	}
	return !u.evicts() && room+2*u.s.MaxBytes > int64(u.s.MaxFiles)*u.s.MaxBytes
}

// oldest checks that no eviction passed over an older file of its folder.
func (u *unit) oldest(t *rapid.T, v view) {
	for _, name := range slices.Sorted(maps.Keys(u.evicted)) {
		if u.judged[name] {
			continue
		}
		u.judged[name] = true
		if u.disk != u.r.paths[u.path] {
			continue // the eviction can have been on the disk before
		}
		place := placeLive
		if u.evicted[name].Target == placeArchive {
			if !u.owns() {
				continue
			}
			place = u.r.label(u.r.paths[u.path])
		}
		held, _ := v.in(place)
		before, _ := u.last.in(place)
		for _, other := range held {
			if other < name && slices.Contains(before, other) {
				u.fail(t, v, "%s was evicted and the older %s stays", name, other)
			}
		}
	}
}
