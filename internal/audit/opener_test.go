// Another disk takes the archive's path after a reader has listed the archive's
// files: a file of the same name there never passes for the listed one.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// otherDisk puts another archive at the path of archive, which holds a file of
// another log under each name of files. restore brings the real one back.
func otherDisk(t *testing.T, archive string, files []securitylog.File) (restore func()) {
	t.Helper()
	back := hideArchive(t, archive, true)
	err := os.WriteFile(filepath.Join(archive, identityFile), []byte(NewRequestID()+"\n"), 0o600)
	for _, f := range files {
		plain := filepath.Join(archive, f.Plain())
		seedEvents(t, plain, Event{ID: "other", Kind: RequestForwarded, RequestID: "other", Time: time.Now().UTC()})
		if f.Packed && err == nil {
			_, err = pack(t.Context(), plain, archive, unboundedArchive)
			err = errors.Join(err, os.Remove(plain))
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		for _, name := range folderNames(t, archive) {
			if err := os.Remove(filepath.Join(archive, name)); err != nil {
				t.Fatal(err)
			}
		}
		back()
	}
}

// lookupThrough looks for the outcome x, recorded at since or later, and runs swap between the listing and the
// first file read.
func lookupThrough(t *testing.T, a *AuditLog, since time.Time, swap func()) (Trace, error) {
	t.Helper()
	ctx := &steppedContext{Context: t.Context(), step: swap}
	list := a.lister
	a.lister = func(inner context.Context, active string, archive folder) (Listing, error) {
		defer func() { ctx.left = 1 }()
		return list(inner, active, archive)
	}
	traces, err := a.FindTransitions(ctx, map[string]TransitionMatch{"x": {Kind: TransitionRejected, Since: since}})
	a.lister = list
	if ctx.left > 0 {
		t.Fatal("the lookup ended before the disk could go")
	}
	return traces["x"], err
}

// awayThenBack expects no answer from the lookup during which another disk comes,
// "unknown" while that one stays, and the outcome once restore has run.
func awayThenBack(t *testing.T, a *AuditLog, since time.Time, archive string, files []securitylog.File) {
	t.Helper()
	var restore func()
	if got, err := lookupThrough(t, a, since, func() { restore = otherDisk(t, archive, files) }); !errors.Is(err, securitylog.ErrAway) {
		t.Errorf("trace %d (%v) as another disk comes, want %v", got, err, securitylog.ErrAway)
	}
	if got, err := lookupThrough(t, a, since, func() {}); err != nil || got != TraceUnknown {
		t.Errorf("trace %d (%v) while another disk is there, want %d", got, err, TraceUnknown)
	}
	restore()
	if got, err := lookupThrough(t, a, since, func() {}); err != nil || got != TraceFound {
		t.Errorf("trace %d (%v) with the archive back, want %d", got, err, TraceFound)
	}
}

// One operation tries the archive folder once, so that it does not wait again for
// each file; the next operation tries it again.
func TestOpenerTriesTheArchiveOnce(t *testing.T) {
	t.Parallel()
	s, path, _ := archivedLog(t)
	a := OpenAudit(path, s)
	closeLog(t, a)
	a.archive.halt(t.Context())
	f := stored(t, path, s.Archive, s.Archive)[0]
	restore := hideArchive(t, s.Archive, true)
	open := a.Opener()
	if _, err := open.Open(f); !errors.Is(err, securitylog.ErrAway) {
		t.Fatalf("opening with the archive away: %v, want %v", err, securitylog.ErrAway)
	}
	restore()
	if _, err := open.Open(f); !errors.Is(err, securitylog.ErrAway) {
		t.Errorf("a second try in one operation: %v, want %v", err, securitylog.ErrAway)
	}
	open = a.Opener()
	file, err := open.Open(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(file.Close(), open.Close()); err != nil {
		t.Error(err)
	}
}

func TestLookupStaysOffAnotherDisk(t *testing.T) {
	t.Parallel()
	for name, plain := range map[string]bool{"packed": false, "plain": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := Settings{MaxBytes: 4 << 10, MaxFiles: 64, WhenFull: FullEvict, Append: true, Storage: Storage{Plain: plain}}
			a, path, archive := archiving(t, s)
			closeLog(t, a)
			if err := a.Commit(t.Context(), Event{Kind: TransitionRejected, Transition: "x"}); err != nil {
				t.Fatal(err)
			}
			commitUntil(t, a, func() bool { return len(stored(t, path, archive, archive)) >= 2 })
			a.archive.halt(t.Context())
			files := stored(t, path, archive, archive)
			if files[0].Packed == plain {
				t.Fatalf("%s is packed: %t", files[0].Name, files[0].Packed)
			}
			awayThenBack(t, a, time.Time{}, archive, files)
		})
	}
}

// The live file is damaged where its archived copy holds the outcome.
func TestLookupProvesTheSecondCopy(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
	if commitN(a, 4) != 4 {
		t.Fatal("a commit was refused")
	}
	shut(t, a) // so no archiver settles the pair
	at := time.Now().UTC().Add(-time.Hour)
	filler := slices.Repeat([]Event{{ID: "f", Kind: RequestForwarded, RequestID: "f", Time: at}}, 200)
	live := securitylog.RotatedName(path, at)
	seedEvents(t, live, slices.Concat(filler, []Event{{ID: "o", Kind: TransitionRejected, Transition: "x", Time: at}}, filler)...)
	// The files read name each other back to the outcome, so only the copy leaves a doubt.
	seedEvents(t, path, Event{ID: "m", Kind: KindRotated, File: filepath.Base(live), Time: at.Add(time.Minute)})
	if _, err := pack(t.Context(), live, archive, unboundedArchive); err != nil {
		t.Fatal(err)
	}
	text := readText(t, live)
	damaged := strings.Replace(text, `"x"`, `"y"`, 1)
	if damaged == text {
		t.Fatal("the outcome is not in the file")
	}
	if err := os.WriteFile(live, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	copies := []securitylog.File{{Name: filepath.Base(live) + securitylog.PackedSuffix, Packed: true}}
	awayThenBack(t, a, at, archive, copies)
}

// A disk that goes and is back before the listing ends hides no file of the log and
// adds none of its own.
func TestListingSeesAShortDisconnect(t *testing.T) {
	t.Parallel()
	s, path, _ := archivedLog(t)
	files := stored(t, path, s.Archive, s.Archive)
	found, err := listOwn(path, archiveOf(path, s.Archive), func(active string, archive folder) (Listing, error) {
		if archive == nil {
			return listWhole(active, nil)
		}
		restore := otherDisk(t, s.Archive, files[:1])
		defer restore()
		return listWhole(active, archive)
	})
	if err != nil || found.Unlisted == nil || slices.ContainsFunc(found.Files, func(f securitylog.File) bool { return f.Archived }) {
		t.Errorf("listed %v, unlisted %v (%v); want the archive away and none of its files", found.Files, found.Unlisted, err)
	}
}
