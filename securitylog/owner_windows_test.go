// Regression test for R08 on Windows: 8.3 short alias and long name derive one lock.

//go:build windows

package securitylog_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestOwnerWindowsEquivalentLeaf(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	longPath := filepath.Join(dir, "very_long_audit_filename.log")
	if err := os.WriteFile(longPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	inPtr, err := windows.UTF16PtrFromString(longPath)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetShortPathName(inPtr, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Skipf("GetShortPathName unsupported on volume: %v", err)
	}
	shortPath := windows.UTF16ToString(buf[:n])
	if strings.EqualFold(filepath.Base(shortPath), filepath.Base(longPath)) {
		t.Skip("volume has 8.3 short name generation disabled")
	}

	owner, err := securitylog.Own(longPath)
	if err != nil {
		t.Fatalf("Own(longPath): %v", err)
	}
	defer func() {
		if err := owner.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	second, err := securitylog.Own(shortPath)
	if !errors.Is(err, securitylog.ErrHeld) {
		if second != nil {
			_ = second.Close()
		}
		t.Fatalf("Own(shortPath=%q) while longPath held = %v, want ErrHeld", shortPath, err)
	}
}
