// A reserve that a stop cuts leaves no file.

package filecheck_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// cutContext ends after its first looks.
type cutContext struct {
	context.Context
	looks int
}

func (c *cutContext) Err() error {
	c.looks--
	if c.looks < 0 {
		return context.Canceled
	}
	return nil
}

func TestReserveStops(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log.reserve")
	const size = 4 << 20
	for looks := range 4 {
		if err := filecheck.Reserve(&cutContext{t.Context(), looks}, path, size); !errors.Is(err, context.Canceled) {
			t.Fatalf("after %d looks: %v, want the stop", looks, err)
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
			t.Fatalf("after %d looks the folder holds %v (%v), want nothing", looks, left, err)
		}
	}
	if err := filecheck.Reserve(t.Context(), path, size); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != size {
		t.Errorf("reserve %v (%v), want %d bytes", info, err, size)
	}
}
