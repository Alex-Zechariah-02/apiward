// Naming a new archive while the log's disk has no room for a second file.

package securitylog

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestNoteReusesTheLinkOnAFullDisk(t *testing.T) {
	t.Parallel()
	full := syscall.ENOSPC
	if runtime.GOOS == "windows" {
		full = syscall.Errno(112) // ERROR_DISK_FULL
	}
	dir := t.TempDir()
	a := &Archive{Dir: filepath.Join(dir, "new"), Link: filepath.Join(dir, "log.archive")}
	refuse := func(string) error { return &os.PathError{Op: "write", Path: a.Link + ".tmp", Err: full} }
	id := strings.Repeat("a", markDigits)
	text := id + "\n" + a.Dir + "\n"
	if err := a.noteWith(text, refuse); !errors.Is(err, full) {
		t.Errorf("without a link: %v, want %v", err, full)
	}
	if _, err := os.Stat(a.Link); err == nil {
		t.Error("a link was made on the full disk")
	}
	older := strings.Repeat("b", markDigits) + "\n" + filepath.Join(dir, "an older and longer path") + "\n"
	if err := os.WriteFile(a.Link, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	other := errors.New("not a full disk")
	if err := a.noteWith(text, func(string) error { return other }); !errors.Is(err, other) {
		t.Errorf("after another failure: %v, want %v", err, other)
	}
	if got, err := a.known(); got != "" || err != nil {
		t.Errorf("after another failure the log names %q (%v), want no archive for the new path", got, err)
	}
	// Text past the block that the link has could be cut in the middle.
	if err := a.noteWith(strings.Repeat("c", oneBlock+1), refuse); !errors.Is(err, full) {
		t.Errorf("a long path: %v, want %v", err, full)
	}
	if data, err := os.ReadFile(a.Link); err != nil || string(data) != older {
		t.Errorf("after a long path the link holds %q (%v), want it unchanged", data, err)
	}
	if err := a.noteWith(text, refuse); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(a.Link); err != nil || string(data) != text {
		t.Errorf("the link holds %q (%v), want %q", data, err, text)
	}
}
