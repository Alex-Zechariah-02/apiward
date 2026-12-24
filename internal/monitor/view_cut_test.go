// Path truncation in views: whole characters at the cut, and the same flag
// live as the stored record will show.

package monitor

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestViewPathKeepsWholeCharacters(t *testing.T) {
	t.Parallel()
	path := "/" + strings.Repeat("é", audit.MaxLoggedPath)
	view := View(audit.Event{Path: path, ForwardedPath: path})
	if !utf8.ValidString(view.Path) || !strings.HasPrefix(path, view.Path) {
		t.Fatalf("view path of %d bytes is not a whole-character prefix", len(view.Path))
	}
}

func TestViewPathCutFlagMatchesStoredRecord(t *testing.T) {
	t.Parallel()
	path := "/" + strings.Repeat("x", audit.MaxLoggedPath-1)
	forwarded := "/" + strings.Repeat("y", audit.MaxLoggedPath+9)
	live := audit.Event{Path: path, ForwardedPath: forwarded}
	stored := live
	stored.ForwardedPath = audit.Cut(forwarded, audit.MaxLoggedPath)
	stored.Truncated = true
	liveView := View(live)
	storedView := View(stored)
	if liveView.Truncated != storedView.Truncated || !liveView.Truncated {
		t.Fatalf("path_truncated live %v, stored %v; want both true", liveView.Truncated, storedView.Truncated)
	}
}

// A live view and the stored record's view name the same cut, also when the
// bound falls inside a character and the cut path ends below it.
func TestViewCutFlagAcrossCharacter(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", audit.MaxLoggedPath-2) + "é" // its last byte is past the bound
	for name, tc := range map[string]struct {
		event audit.Event
		cut   bool
	}{
		"path":                {audit.Event{Path: "/" + long}, true},
		"forwarded path only": {audit.Event{Path: "/a", ForwardedPath: "/" + long}, false},
		"path and forwarded":  {audit.Event{Path: "/" + long, ForwardedPath: "/a"}, true},
		"neither":             {audit.Event{Path: "/a", ForwardedPath: "/b"}, false},
	} {
		stored := tc.event
		stored.Bound()
		live, read := View(tc.event), View(stored)
		if live.Truncated != tc.cut || read.Truncated != tc.cut || live.Path != read.Path {
			t.Errorf("%s: cut live %t, stored %t, want %t; paths %q and %q", name, live.Truncated, read.Truncated, tc.cut, live.Path, read.Path)
		}
	}
}
