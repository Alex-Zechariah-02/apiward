// Read's bound: a limit too large to add the probe byte to is refused
// instead of reading the file as empty.

package filecheck

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestReadRefusesUnusableLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{-1, math.MaxInt64} {
		if data, err := Read(path, limit, nil); err == nil {
			t.Errorf("limit %d read %q", limit, data)
		}
	}
	if data, err := Read(path, 3, nil); err != nil || string(data) != "abc" {
		t.Fatalf("limit 3: %q, %v", data, err)
	}
}
