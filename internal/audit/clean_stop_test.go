// When a start takes the last stop for a clean one.
package audit

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// Every form of a file follows one rule: a clean stop is audit.closed as the last
// event of the last whole batch.
func TestCleanStopRule(t *testing.T) {
	t.Parallel()
	closing := audittest.Event{Kind: KindClosed, Members: `"note":"whole"`}
	for name, tc := range map[string]struct {
		end     func(*audittest.Log)
		change  string
		clean   bool
		unknown []string
	}{
		"whole":         {end: func(l *audittest.Log) { l.Batch(closing) }, clean: true},
		"cut after it":  {end: func(l *audittest.Log) { l.Batch(closing); l.Open(audittest.Admitted("cut")) }, clean: true},
		"no trailer":    {end: func(l *audittest.Log) { l.Open(closing) }, unknown: []string{"open"}},
		"altered":       {end: func(l *audittest.Log) { l.Batch(closing) }, change: "whole"},
		"damage after":  {end: func(l *audittest.Log) { l.Batch(closing); l.Raw("damage\n") }},
		"event after":   {end: func(l *audittest.Log) { l.Batch(closing, audittest.Forwarded("x")) }, unknown: []string{"open"}},
		"broken before": {end: func(l *audittest.Log) { l.Batch(audittest.Forwarded("early")); l.Batch(closing) }, change: "early"},
	} {
		for _, form := range []string{"active", "plain", "packed"} {
			t.Run(name+" "+form, func(t *testing.T) {
				t.Parallel()
				l := audittest.NewLog(9)
				l.Batch(audittest.Admitted("open"))
				tc.end(l)
				content := l.Content()
				if tc.change != "" {
					content = altered(t, content, tc.change, "other")
				}
				path := filepath.Join(t.TempDir(), audittest.Active)
				file := path
				if form != "active" {
					file = filepath.Join(filepath.Dir(path), l.Rotate().Name)
				}
				if err := os.WriteFile(file, content, 0o600); err != nil {
					t.Fatal(err)
				}
				if form == "packed" {
					if _, err := pack(t.Context(), file, filepath.Dir(path), unboundedArchive); err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(file); err != nil {
						t.Fatal(err)
					}
				}
				_, unknown, counts := reopen(t, path)
				if (counts == nil) != tc.clean || !slices.Equal(unknown, tc.unknown) {
					t.Errorf("counts %v and unknown outcomes %v, want a clean stop: %t, and %v", counts, unknown, tc.clean, tc.unknown)
				}
			})
		}
	}
}

// A replacement took the closing batch out of the log: its sync had failed.
func TestExcludedClosing(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Admitted("open"))
	closing := l.Batch(audittest.Closed())
	old := l.Rotate()
	l.Run(9)
	l.Batch(audittest.Replaced(reasonSync, old.Name, closing.Start))
	if _, unknown, counts := reopen(t, l.Save(t)); counts == nil || !slices.Equal(unknown, []string{"open"}) {
		t.Errorf("counts %v and unknown outcomes %v, want that of open", counts, unknown)
	}
}

// The first write of a new file failed: the replacement names no file, and what came
// before is still open.
func TestReplacedNewFileHidesNothing(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Admitted("open"))
	l.Rotate()
	l.Run(9)
	l.Batch(audittest.Replaced(reasonSync, "", 0))
	if _, unknown, counts := reopen(t, l.Save(t)); counts == nil || !slices.Equal(unknown, []string{"open"}) {
		t.Errorf("counts %v and unknown outcomes %v, want that of open", counts, unknown)
	}
}
