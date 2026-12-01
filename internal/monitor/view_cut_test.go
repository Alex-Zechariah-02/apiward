// A view of a long path keeps whole characters, as the stored record does.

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
