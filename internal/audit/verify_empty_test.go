// VerifyChain predecessor positions when a given file is empty: each file
// keeps its position, so only the first given file's predecessor is skipped.

package audit

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestVerifyCountsEmptyFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	empty := filepath.Join(dir, "audit-empty.log")
	second := filepath.Join(dir, "audit-second.log")
	third := filepath.Join(dir, "audit-third.log")
	records := map[string]string{
		empty:  "",
		second: `{"event_id":"bbbb-1","kind":"` + KindRotated + `","file":"missing-second.log"}` + "\n",
		third:  `{"event_id":"bbbb-2","kind":"` + KindRotated + `","file":"gone.log"}` + "\n",
	}
	for path, text := range records {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := VerifyChain([]string{empty, second, third}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"missing-second.log", "gone.log"}
	if !slices.Equal(report.Missing, want) {
		t.Fatalf("missing predecessors %v, want %v", report.Missing, want)
	}
	control, err := VerifyChain([]string{second, third}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(control.Missing, []string{"gone.log"}) {
		t.Fatalf("control missing predecessors %v, want [gone.log]", control.Missing)
	}
}
