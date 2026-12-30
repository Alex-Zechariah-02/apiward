// The start on a contested file at a bad moment: a crash before the new file has its first
// record, a folder without room for another file, and a file that cannot be set aside.

package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// A crash can leave the contested file set aside and the new one missing or empty. The next
// start goes on there: it sets nothing else aside, and it says once what is not proven.
func TestCrashBeforeTheNewFileHasARecord(t *testing.T) {
	t.Parallel()
	for name, empty := range map[string]bool{"no new file": false, "empty new file": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := selfNamed()
			image := ""
			finish(t, openTest(t, l.Save(t), Settings{OutcomeWindow: time.Minute}, func(a *AuditLog) {
				a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
					var err error
					if flag&os.O_EXCL != 0 {
						if image = crashed(t, name); empty {
							err = os.WriteFile(image, nil, perm)
						}
					}
					file, openErr := os.OpenFile(name, flag, perm)
					return file, errors.Join(err, openErr)
				}
			}, true))
			if image == "" {
				t.Fatal("the start opened no new file")
			}
			a, unknown, counts := reopen(t, image)
			files, got := rotated(t, a.path), records(t, a.path)
			if len(files) != 2 || !bytes.Equal(readBytes(t, files[1]), l.Content()) {
				t.Fatalf("rotated files %v, want the contested one with its bytes as the second", files)
			}
			if !slices.Equal(kinds(got), []string{KindRotated, KindReconciled}) || got[0].File != filepath.Base(files[1]) || len(unknown) != 0 || counts["unreadable"] != 1 {
				t.Errorf("the start wrote %+v, want the name of %s and one place that proves nothing", got, files[1])
			}
			if trace := traced(t, a, "kept", "void"); !slices.Equal(trace, []Trace{TraceFound, TraceUnknown}) {
				t.Errorf("traces %v, want the event before the conflict found and the other one unknown", trace)
			}
			// The conflict is still near enough to be read, but in an older file.
			next, _, _ := reopen(t, crashed(t, a.path))
			if files := rotated(t, next.path); len(files) != 2 {
				t.Errorf("the start after that left %v, want no other file set aside", files)
			}
		})
	}
}

// As a replacement, the new file may pass the bound of the folder: what the start owes is
// saved, and the log is full only once that file is.
func TestContestedFileOfAFullFolder(t *testing.T) {
	t.Parallel()
	l := selfNamed()
	path := l.Save(t)
	a := openTest(t, path, Settings{MaxBytes: receiptRoom + l.Size(), MaxFiles: 1, WhenFull: FullRefuse, OutcomeWindow: time.Minute}, nil, true)
	defer finish(t, a)
	if got := kinds(records(t, a.path)); !slices.Equal(got, []string{KindRotated, KindReconciled}) {
		t.Errorf("the new file holds %v", got)
	}
	var err error
	for range 1000 {
		if err = a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: NewRequestID()}); err != nil {
			break
		}
	}
	if !errors.Is(err, errStorageFull) || a.currentHealth() != healthFull {
		t.Errorf("state %d and %v, want a full log", a.currentHealth(), err)
	}
}

// The contested file cannot be set aside at once, or the new one does not open. Nothing
// more goes into the old file, and what the start owes is saved in its order later.
func TestContestedFileIsReplacedLater(t *testing.T) {
	t.Parallel()
	noOpen := func(refused error) func(*testing.T, *AuditLog) func() {
		return func(_ *testing.T, a *AuditLog) func() {
			a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if flag&os.O_EXCL != 0 {
					return nil, refused
				}
				return os.OpenFile(name, flag, perm)
			}
			return func() { a.opener = os.OpenFile }
		}
	}
	for name, tc := range map[string]struct {
		breaks func(*testing.T, *AuditLog) (mend func())
		state  logHealth
		moved  bool // the old file has its new name before the failure
	}{
		"rename refused": {breaks: noRename, state: healthDown},
		"lock lost": {breaks: func(t *testing.T, a *AuditLog) func() {
			a.syncer = func(*os.File) error {
				letGo(t, a)
				return nil
			}
			return func() { ownAgain(t, a) }
		}, state: healthLost},
		"no new file": {breaks: noOpen(errTest), state: healthDown, moved: true},
		"no space":    {breaks: noOpen(diskFullError()), state: healthDown, moved: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := selfNamed()
			l.Raw("{")
			a := newLog(l.Save(t), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: 8, OutcomeWindow: time.Minute, Append: true})
			a.arm(Settings{})
			t.Cleanup(func() {
				if a.file != nil {
					if err := a.file.Close(); err != nil {
						t.Error(err)
					}
				}
				if err := a.release(); err != nil {
					t.Error(err)
				}
			})
			mend := tc.breaks(t, a)
			if err := a.begin(Settings{}); err != nil {
				t.Fatal(err)
			}
			a.RecordStartup(Event{Kind: "gateway.started"})
			for range 2 {
				if a.currentHealth() != tc.state || !a.Failed() {
					t.Fatalf("state %d, want %d", a.currentHealth(), tc.state)
				}
				files := rotated(t, a.path)
				if tc.moved != (len(files) == 2) {
					t.Fatalf("rotated files %v, want the contested one there: %t", files, tc.moved)
				}
				if old := append(files, a.path)[1]; !bytes.Equal(readBytes(t, old), l.Content()) {
					t.Fatalf("%s changed", old)
				}
				a.retryHealth()
			}
			mend()
			a.retryHealth()
			if a.Failed() {
				t.Fatalf("state %d, want a log that writes again", a.currentHealth())
			}
			files, got := rotated(t, a.path), records(t, a.path)
			if len(files) != 2 || !bytes.Equal(readBytes(t, files[1]), l.Content()) {
				t.Fatalf("rotated files %v, want the contested one with its bytes as the second", files)
			}
			old := filepath.Base(files[1])
			want := []string{KindRecovered, KindRecovered, KindReconciled, "gateway.started"}
			if tc.moved {
				// The whole file is sound, so no record takes a part of it out.
				want = append([]string{KindRotated}, want...)
			}
			if !slices.Equal(kinds(got), want) || got[len(got)-3].File != old || got[len(got)-3].Offset != l.Size()-1 {
				t.Fatalf("the new file holds %+v, want %v with the cut record of %s", got, want, old)
			}
			if tc.moved {
				if got[0].File != old || got[1].Reason != reasonRotation || got[1].File != "" {
					t.Errorf("the new file starts with %+v, want it after %s", got[:2], old)
				}
			} else if got[0].File != old || got[0].Reason != reasonRotation || got[0].Offset != l.Size() {
				t.Errorf("the new file starts with %+v, want the name of %s and its end %d", got[0], old, l.Size())
			}
		})
	}
}

// noRename makes the file of a one that cannot be renamed once the start has synced it.
func noRename(t *testing.T, a *AuditLog) (mend func()) {
	t.Helper()
	if runtime.GOOS != "windows" {
		if os.Geteuid() == 0 {
			t.Skip("root may rename in every folder")
		}
		dir := filepath.Dir(a.path)
		access := func(mode os.FileMode) {
			if err := os.Chmod(dir, mode); err != nil {
				t.Error(err)
			}
		}
		a.syncer = func(*os.File) error {
			access(0o500)
			return nil
		}
		return func() { access(0o700) }
	}
	var reader *os.File
	a.syncer = func(*os.File) (err error) {
		reader, err = os.Open(a.path)
		return err
	}
	return func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}
}
