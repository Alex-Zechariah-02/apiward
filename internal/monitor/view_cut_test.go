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
