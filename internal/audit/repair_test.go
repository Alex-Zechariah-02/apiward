// The repair of a torn last line: it follows the line in the same file, before
// anything else, also when that file has reached its size bound.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRepairFollowsTornLineAtSizeBound(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	seedEvents(t, path, Event{Kind: RequestAdmitted, RequestID: "open", Time: time.Now().UTC()})
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	torn := string(whole) + `{"kind":"request.for`
	if err := os.WriteFile(path, []byte(torn), 0o600); err != nil {
		t.Fatal(err)
	}
	log := OpenAudit(path, Settings{MaxBytes: int64(len(torn)), MaxFiles: 8, Append: true, OutcomeWindow: time.Minute})
	if err := log.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	files := rotated(t, path)
	if len(files) == 0 {
		t.Fatal("the file at its bound did not rotate after its repair")
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	rest, found := strings.CutPrefix(string(data), torn+"\n")
	if !found || !strings.Contains(strings.SplitN(rest, "\n", 2)[0], `"kind":"audit.recovered"`) {
		t.Fatalf("after the torn line the file holds %.200q, want a line break and the repair", strings.TrimPrefix(string(data), torn))
	}
	if strings.Contains(rest, RequestUnknown) {
		t.Error("the repair shares its batch past the size bound")
	}
	report, err := VerifyChain([]string{files[0]}, nil)
	if err != nil || report.Unchained != 2 {
		t.Errorf("the torn file's chain: %+v (%v), want its two seeded lines unchained", report, err)
	}
}
