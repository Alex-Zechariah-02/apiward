// How far damage, a conflict or a cut batch reaches: only what it can hide is in
// doubt, and what comes after it counts.
package audit

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func TestReachOfDamage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		write      func(t *testing.T, l *audittest.Log)
		unknown    []string
		unreadable uint64
	}{
		"a damaged line before a new run": {func(_ *testing.T, l *audittest.Log) {
			l.Raw("damaged\n")
			l.Batch(audittest.Admitted("new"))
		}, []string{"new"}, 1},
		"a conflict before a new run": {func(_ *testing.T, l *audittest.Log) {
			l.Batch(audittest.Admitted("old"))
			l.Batch(audittest.Replaced(reasonRotation, audittest.Active, 0))
			l.Rotate()
			l.Run(9)
			l.Batch(audittest.Admitted("new"))
		}, []string{"new"}, 1},
		"a cut batch long after the last whole one": {func(_ *testing.T, l *audittest.Log) {
			l.Batch(audittest.Admitted("first"))
			l.Rotate()
			l.Batch(audittest.Admitted("second"))
			l.Rotate()
			l.Seq += 300_000 // milliseconds
			l.Open(audittest.Admitted("cut"))
		}, []string{"first", "second"}, 0},
		"an altered closing batch right after a rotation": {func(t *testing.T, l *audittest.Log) {
			l.Batch(audittest.Admitted("open"))
			l.Rotate()
			l.Batch(audittest.Event{Kind: KindClosed, Members: `"note":"whole"`})
			content := altered(t, l.Content(), "whole", "other")
			l.Cut(len(content))
			l.Raw(string(content))
		}, nil, 3},
		"an altered batch right after a rotation, then a closing one": {func(t *testing.T, l *audittest.Log) {
			l.Batch(audittest.Admitted("open"))
			l.Rotate()
			l.Batch(audittest.Event{Kind: RequestForwarded, Members: `"note":"whole"`})
			l.Batch(audittest.Closed())
			content := altered(t, l.Content(), "whole", "other")
			l.Cut(len(content))
			l.Raw(string(content))
		}, nil, 5},
		"a claim without a range after an admission": {func(_ *testing.T, l *audittest.Log) {
			l.Batch(audittest.Admitted("old"))
			l.Rotate()
			l.Run(9)
			l.Batch(audittest.Replaced("other", "gone.log", 0))
			l.Rotate()
			l.Run(9)
			l.Batch(audittest.Admitted("new"))
		}, []string{"new"}, 1},
		"a claim without a range before a clean stop": {func(_ *testing.T, l *audittest.Log) {
			l.Batch(audittest.Replaced("other", "gone.log", 0))
			l.Batch(audittest.Admitted("old"), audittest.Closed())
		}, nil, 1},
		"a claim on the outcome in a newer file": {func(_ *testing.T, l *audittest.Log) {
			same := audittest.NewLog(9)
			same.Rotate()
			same.Run(9)
			l.Batch(audittest.Replaced(reasonSync, "audit-2026-12-28T00-00-01.000.log", same.Batch(audittest.Admitted("old")).End))
			l.Rotate()
			l.Run(9)
			l.Batch(audittest.Admitted("old"))
			l.Batch(audittest.Forwarded("old"))
			l.Rotate()
			l.Run(9)
			l.Batch(audittest.Admitted("new"))
		}, []string{"new"}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := audittest.NewLog(9)
			tc.write(t, l)
			_, unknown, counts := reopen(t, l.Save(t))
			if !slices.Equal(unknown, tc.unknown) || counts == nil || counts["unreadable"] != tc.unreadable {
				t.Errorf("unknown outcomes %v and counts %v, want %v and %d unreadable", unknown, counts, tc.unknown, tc.unreadable)
			}
		})
	}
}

// A recovery can take records only out of an older file, whether or not the active
// one is given.
func TestVerifyRefusesAClaimOnANewerFile(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Replaced(reasonSync, "audit-2026-12-28T00-00-01.000.log", 0))
	first := l.Rotate()
	l.Run(9)
	l.Batch(audittest.Admitted("a"))
	second := l.Rotate()
	l.Batch(audittest.Admitted("b"))
	path := l.Save(t)
	paths := []string{filepath.Join(filepath.Dir(path), first.Name), filepath.Join(filepath.Dir(path), second.Name), path}
	for _, given := range [][]string{paths, paths[:2]} {
		report, err := VerifyChain(given, nil)
		if err != nil || !slices.ContainsFunc(report.Problems, func(p string) bool { return strings.HasSuffix(p, conflictOrder) }) {
			t.Errorf("%d files: problems %v, %v, want one that ends with %q", len(given), report.Problems, err, conflictOrder)
		}
	}
}

func TestActiveOf(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		given []string
		want  string
	}{
		"active alone":         {[]string{"audit.log"}, ""},
		"unknown names":        {[]string{"old.log", "new.log"}, ""},
		"rotated and active":   {[]string{"a/audit-2026-12-28T00-00-00.000.log", "a/audit.log"}, "audit.log"},
		"rotated ones alone":   {[]string{"a/orders-api-2026-12-28T00-00-00.000.log.gz"}, "orders-api.log"},
		"no extension":         {[]string{"audit-2026-12-28T00-00-00.000"}, "audit"},
		"of an older version":  {[]string{"audit.log.12"}, "audit.log"},
		"a name like a number": {[]string{"audit.log.012"}, ""},
	} {
		if got := activeOf(tc.given); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// A checkpoint whose digest cannot be read names no head.
func TestUnreadableCheckpointNamesNoHead(t *testing.T) {
	t.Parallel()
	b := Batch{Lines: []Line{{Kind: KindCheckpoint, Control: &Control{Digest: "x"}}}}
	if _, found := b.named(); found {
		t.Error("an unreadable digest counts as a head")
	}
}
