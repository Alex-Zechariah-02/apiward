// A run that another run followed does not come back: verification remembers it.
package audit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// TestRunComesAgain verifies a file of one run, a file of another and a copy of
// the first under another name.
func TestRunComesAgain(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(10)
	l.Batch(audittest.Admitted("a"))
	first := l.Rotate()
	l.Run(10)
	l.Batch(audittest.Admitted("b"))
	second := l.Rotate()
	dir := t.TempDir()
	write := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	paths := []string{write(first.Name, first.Content), write(second.Name, second.Content),
		write("audit-2026-12-28T00-00-09.000.log", first.Content)}
	got, err := VerifyChain(paths, nil)
	want := paths[2] + ": offset 0: the run goes on after another run"
	if err != nil || len(got.Problems) != 1 || got.Problems[0] != want {
		t.Fatalf("problems %q, want %q only: %v", got.Problems, want, err)
	}
}
