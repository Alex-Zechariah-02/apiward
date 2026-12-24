// Cursor decoding enforces the encoded and identity bounds before allocation.

package monitor

import (
	"encoding/json"
	"math"
	"runtime"
	"strings"
	"testing"
)

// A rotated name of the longest length pages like a short one.
func TestCursorHoldsLongNames(t *testing.T) {
	t.Parallel()
	const longest = 255
	for _, letter := range []string{"a", `"`} {
		name := strings.Repeat(letter, longest)
		if DecodeCursor(EncodeCursor(Cursor{File: name, First: strings.Repeat("x", maxFirst), Offset: math.MaxInt64, Prior: name, Archived: true, Gap: true})) == nil {
			t.Errorf("a cursor with two names of %d times %s is refused", longest, letter)
		}
	}
}

func TestDecodeCursorBounds(t *testing.T) {
	// Serial: it samples process-wide allocation counters.
	baseRaw, err := json.Marshal(Cursor{File: "", First: "a", Offset: 0})
	if err != nil {
		t.Fatal(err)
	}
	baseLen := len(baseRaw)
	exact := EncodeCursor(Cursor{File: strings.Repeat("a", maxCursor-baseLen), First: "a", Offset: 0})
	if DecodeCursor(exact) == nil {
		t.Fatalf("cursor at %d bytes refused", maxCursor)
	}
	over := EncodeCursor(Cursor{File: strings.Repeat("a", maxCursor-baseLen+1), First: "a", Offset: 0})
	if DecodeCursor(over) != nil {
		t.Fatalf("cursor at %d bytes accepted", maxCursor+1)
	}
	if DecodeCursor(EncodeCursor(Cursor{File: "audit.log", First: strings.Repeat("x", maxFirst)})) == nil {
		t.Fatalf("cursor with %d-byte first ID refused", maxFirst)
	}
	if DecodeCursor(EncodeCursor(Cursor{File: "audit.log", First: strings.Repeat("x", maxFirst+1)})) != nil {
		t.Fatalf("cursor with %d-byte first ID accepted", maxFirst+1)
	}
	// A cursor far past the bound is refused before decoding allocates for it.
	huge := strings.Repeat("A", 1<<20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	DecodeCursor(huge)
	runtime.ReadMemStats(&after)
	if spent := after.TotalAlloc - before.TotalAlloc; spent >= uint64(len(huge))/2 {
		t.Fatalf("a 1 MiB cursor allocated %d bytes before it was refused", spent)
	}
}
