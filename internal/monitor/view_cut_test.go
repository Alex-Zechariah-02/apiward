// Path truncation in views: whole characters at the cut, and the same flag
// live as the stored record will show.

package monitor

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// The window keeps many requests, also those of clients without an account, so it keeps
// no text of the length that a client chose.
func TestEntryBoundsWhatClientsSend(t *testing.T) {
	t.Parallel()
	const long = 1 << 20
	ours := map[string]string{
		"RequestID":     "the gateway makes it",
		"Operation":     "the policy names it",
		"API":           "the policy names it",
		"Upstream":      "the policy names it",
		"Generation":    "the policy's number",
		"Code":          "one of the gateway's codes",
		"Subject":       "the issuer signed it",
		"ClientAddress": "an address that was parsed",
	}
	event := audit.Event{}
	for _, field := range reflect.ValueOf(&event).Elem().Fields() {
		if field.Kind() == reflect.String && field.CanSet() {
			field.SetString(strings.Repeat("x", long))
		}
	}
	entry := reflect.ValueOf(newEntry(event))
	for at, field := range entry.Fields() {
		if field.Kind() != reflect.String || ours[at.Name] != "" {
			continue
		}
		if n := field.Len(); n > keptPath {
			t.Errorf("%s keeps %d bytes, want at most %d, or a reason why no client chooses it", at.Name, n, keptPath)
		}
	}
	if got := newEntry(audit.Event{Method: strings.Repeat("M", long)}).Method; len(got) != audit.MaxLoggedMethod {
		t.Errorf("a method of %d bytes keeps %d, want %d as in its record", long, len(got), audit.MaxLoggedMethod)
	}
}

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
