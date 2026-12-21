// The eviction pass: a file the pass cannot describe stays, still counts
// against its folder's budget and never stops the other evictions; any
// other failure ends the pass; the rules run in order.

package securitylog_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func archived(name string, bytes int64) securitylog.File {
	return securitylog.File{Name: name, Dir: "archive", Bytes: bytes, Archived: true}
}

// budget is the archive-budget rule both logs run: the oldest archived file
// while the archive holds more than bound, less the bytes the pass keeps.
func budget(bound int64) securitylog.Rule {
	return securitylog.Rule{Reason: "archive_budget", Pick: func(c []securitylog.File, kept func(bool) int64) securitylog.Choice {
		return securitylog.Choice{At: securitylog.OldestOver(c, true, bound-kept(true))}
	}}
}

// Each file fits the budget alone and the two exceed it: the unreadable
// oldest file stays and counts, so the newer one goes.
func TestTrimCountsUnreadableFile(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("old.log.gz", 100), archived("new.log.gz", 100)}
	var evicted, reported []string
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{budget(101)},
		Evict: func(files []securitylog.File, at int, _ string, _ uint64) error {
			if files[at].Name == "old.log.gz" {
				return fmt.Errorf("%w: not gzip", securitylog.ErrUnreadable)
			}
			evicted = append(evicted, files[at].Name)
			return nil
		},
		Report: func(f securitylog.File, _ error) { reported = append(reported, f.Name) },
	})
	if err != nil || !slices.Equal(evicted, []string{"new.log.gz"}) || !slices.Equal(reported, []string{"old.log.gz"}) {
		t.Fatalf("evicted %v, reported %v, err %v", evicted, reported, err)
	}
	if len(left) != 1 || left[0].Name != "old.log.gz" || listing[1].Name != "new.log.gz" {
		t.Fatalf("left %v, listing %v", left, listing)
	}
}

func TestTrimStopsAtFailure(t *testing.T) {
	t.Parallel()
	failed := errors.New("record refused")
	var reasons []string
	pass := securitylog.Pass{
		Rules: []securitylog.Rule{budget(0), {Reason: "log_budget", Pick: func([]securitylog.File, func(bool) int64) securitylog.Choice {
			reasons = append(reasons, "log_budget")
			return securitylog.Choice{At: -1}
		}}},
		Evict: func(_ []securitylog.File, _ int, reason string, _ uint64) error {
			reasons = append(reasons, reason)
			return failed
		},
		Report: func(securitylog.File, error) {},
	}
	listing := []securitylog.File{{Name: "live.log", Bytes: 5}, archived("a.log", 5)}
	left, err := securitylog.Trim(context.Background(), listing, pass)
	if !errors.Is(err, failed) || len(left) != 2 || !slices.Equal(reasons, []string{"archive_budget"}) {
		t.Fatalf("left %v, err %v, reasons %v", left, err, reasons)
	}
	pass.Evict = func(_ []securitylog.File, _ int, reason string, _ uint64) error {
		reasons = append(reasons, reason)
		return nil
	}
	reasons = nil
	left, err = securitylog.Trim(context.Background(), listing, pass)
	if err != nil || len(left) != 1 || left[0].Name != "live.log" || !slices.Equal(reasons, []string{"archive_budget", "log_budget"}) {
		t.Fatalf("left %v, err %v, reasons %v", left, err, reasons)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if left, err := securitylog.Trim(ended, listing, pass); err != nil || len(left) != 2 {
		t.Fatalf("an ended pass evicted: left %v, err %v", left, err)
	}
}

// Evict's at indexes the listing, so a kept file does not move the next
// pick onto a wrong file, and the pass hands Evict the rule's Seen count.
func TestTrimEvictsListingIndex(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("old.log.gz", 100), archived("new.log.gz", 100)}
	type call struct {
		name string
		seen uint64
	}
	var calls []call
	var reported []string
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{{Reason: "archive_budget", Pick: func(c []securitylog.File, _ func(bool) int64) securitylog.Choice {
			return securitylog.Choice{At: securitylog.OldestOver(c, true, 0), Seen: 7}
		}}},
		Evict: func(files []securitylog.File, at int, _ string, seen uint64) error {
			calls = append(calls, call{name: files[at].Name, seen: seen})
			if files[at].Name == "old.log.gz" {
				return fmt.Errorf("%w: not gzip", securitylog.ErrUnreadable)
			}
			return nil
		},
		Report: func(f securitylog.File, err error) {
			if !errors.Is(err, securitylog.ErrUnreadable) {
				t.Errorf("reported error %v, want ErrUnreadable", err)
			}
			reported = append(reported, f.Name)
		},
	})
	if err != nil || !slices.Equal(calls, []call{{"old.log.gz", 7}, {"new.log.gz", 7}}) || !slices.Equal(reported, []string{"old.log.gz"}) {
		t.Fatalf("calls %v, reported %v, err %v", calls, reported, err)
	}
	if len(left) != 1 || left[0].Name != "old.log.gz" {
		t.Fatalf("left %v", left)
	}
}

// A rule whose files are all kept or gone is never called: the pass breaks
// on empty candidates before it asks Pick.
func TestTrimSkipsRuleWithoutCandidates(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("a.log.gz", 100), archived("b.log.gz", 100)}
	pick := func(c []securitylog.File, _ func(bool) int64) securitylog.Choice {
		if len(c) == 0 {
			t.Error("Pick saw no candidates")
			return securitylog.Choice{At: -1}
		}
		return securitylog.Choice{At: 0}
	}
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{{Reason: "first", Pick: pick}, {Reason: "second", Pick: pick}},
		Evict: func([]securitylog.File, int, string, uint64) error {
			return fmt.Errorf("%w: not gzip", securitylog.ErrUnreadable)
		},
		Report: func(_ securitylog.File, err error) {
			if !errors.Is(err, securitylog.ErrUnreadable) {
				t.Errorf("reported error %v, want ErrUnreadable", err)
			}
		},
	})
	if err != nil || !slices.Equal(left, listing) {
		t.Fatalf("left %v, err %v", left, err)
	}
}

// An eviction error keeps its file however deep ErrUnreadable is wrapped.
func TestTrimKeepsWrappedUnreadable(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("old.log.gz", 100), archived("new.log.gz", 100)}
	var evicted []string
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{budget(101)},
		Evict: func(files []securitylog.File, at int, _ string, _ uint64) error {
			if files[at].Name == "old.log.gz" {
				return fmt.Errorf("describing old.log.gz: %w", fmt.Errorf("%w: not gzip", securitylog.ErrUnreadable))
			}
			evicted = append(evicted, files[at].Name)
			return nil
		},
		Report: func(_ securitylog.File, err error) {
			if !errors.Is(err, securitylog.ErrUnreadable) {
				t.Errorf("reported error %v, want ErrUnreadable", err)
			}
		},
	})
	if err != nil || !slices.Equal(evicted, []string{"new.log.gz"}) {
		t.Fatalf("evicted %v, err %v", evicted, err)
	}
	if len(left) != 1 || left[0].Name != "old.log.gz" {
		t.Fatalf("left %v", left)
	}
}

// A file the archive rule kept counts against the archive's bound only:
// the log rule sees its folder empty and never picks the log file.
func TestTrimKeptArchiveFileNotChargedToLog(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("a.log.gz", 100), {Name: "l.log", Dir: "live", Bytes: 100}}
	var evicted []string
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{budget(50), {Reason: "log_budget", Pick: func(c []securitylog.File, kept func(bool) int64) securitylog.Choice {
			return securitylog.Choice{At: securitylog.OldestOver(c, false, 150-kept(false))}
		}}},
		Evict: func(files []securitylog.File, at int, _ string, _ uint64) error {
			if files[at].Name == "a.log.gz" {
				return fmt.Errorf("%w: not gzip", securitylog.ErrUnreadable)
			}
			evicted = append(evicted, files[at].Name)
			return nil
		},
		Report: func(_ securitylog.File, err error) {
			if !errors.Is(err, securitylog.ErrUnreadable) {
				t.Errorf("reported error %v, want ErrUnreadable", err)
			}
		},
	})
	if err != nil || slices.Contains(evicted, "l.log") {
		t.Fatalf("evicted %v, err %v", evicted, err)
	}
	if !slices.Equal(left, listing) {
		t.Fatalf("left %v, want %v", left, listing)
	}
}

func TestOldestOver(t *testing.T) {
	t.Parallel()
	files := []securitylog.File{{Name: "live", Bytes: 50}, archived("a", 30), archived("b", 30)}
	for _, tc := range []struct {
		archived bool
		bound    int64
		want     int
	}{{true, 59, 1}, {true, 60, -1}, {false, 49, 0}, {false, 50, -1}} {
		if got := securitylog.OldestOver(files, tc.archived, tc.bound); got != tc.want {
			t.Errorf("OldestOver(archived %v, bound %d) = %d, want %d", tc.archived, tc.bound, got, tc.want)
		}
	}
}
