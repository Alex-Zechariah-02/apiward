// A request's view is the reader's own copy: changing it leaves the entry.

package monitor

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestViewModulesAreCopied(t *testing.T) {
	t.Parallel()
	e := newEntry(audit.Event{Modules: map[string]string{"m": "passed"}})
	e.View().Modules["m"] = "changed"
	if got := e.View().Modules["m"]; got != "passed" {
		t.Fatalf("entry module result %q after a reader changed its view, want passed", got)
	}
}
