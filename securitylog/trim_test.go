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
		return securitylog.Take(securitylog.OldestOver(c, true, bound-kept(true)), 0)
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
		Evict: func(e securitylog.Eviction) error {
			if e.File.Name == "old.log.gz" {
				return fmt.Errorf("%w: not gzip", securitylog.ErrUnreadable)
			}
			evicted = append(evicted, e.File.Name)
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
			return securitylog.Choice{}
		}}},
		Evict: func(e securitylog.Eviction) error {
			reasons = append(reasons, e.Reason)
			return failed
		},
		Report: func(securitylog.File, error) {},
	}
	listing := []securitylog.File{{Name: "live.log", Bytes: 5}, archived("a.log", 5)}
	left, err := securitylog.Trim(context.Background(), listing, pass)
	if !errors.Is(err, failed) || len(left) != 2 || !slices.Equal(reasons, []string{"archive_budget"}) {
		t.Fatalf("left %v, err %v, reasons %v", left, err, reasons)
	}
	pass.Evict = func(e securitylog.Eviction) error {
		reasons = append(reasons, e.Reason)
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

// A kept file does not move the next pick onto a wrong file, it still
// counts as the older file, and Evict gets the rule's seen count.
func TestTrimEvictsListingIndex(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("old.log.gz", 100), archived("new.log.gz", 100)}
	type call struct {
		name  string
		seen  uint64
		older bool
	}
	var calls []call
	var reported []string
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{{Reason: "archive_budget", Pick: func(c []securitylog.File, _ func(bool) int64) securitylog.Choice {
			return securitylog.Take(securitylog.OldestOver(c, true, 0), 7)
		}}},
		Evict: func(e securitylog.Eviction) error {
			calls = append(calls, call{name: e.File.Name, seen: e.Seen, older: e.Older})
			if e.File.Name == "old.log.gz" {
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
	if err != nil || !slices.Equal(calls, []call{{"old.log.gz", 7, false}, {"new.log.gz", 7, true}}) || !slices.Equal(reported, []string{"old.log.gz"}) {
		t.Fatalf("calls %v, reported %v, err %v", calls, reported, err)
	}
	if len(left) != 1 || left[0].Name != "old.log.gz" {
		t.Fatalf("left %v", left)
	}
}

// A rule that picks nothing evicts nothing: the listing comes back whole.
func TestTrimZeroChoiceEvictsNothing(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("a.log.gz", 100), archived("b.log.gz", 100)}
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{{Reason: "archive_budget", Pick: func([]securitylog.File, func(bool) int64) securitylog.Choice {
			return securitylog.Choice{}
		}}},
		Evict: func(e securitylog.Eviction) error {
			t.Errorf("evicted %v", e.File.Name)
			return nil
		},
	})
	if err != nil || !slices.Equal(left, listing) {
		t.Fatalf("left %v, err %v", left, err)
	}
}

// Older comes from the listing left: the first pick still has older files
// behind it, the later picks of the oldest file have none.
func TestTrimOlderFollowsListing(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("a.log.gz", 100), archived("b.log.gz", 100), archived("c.log.gz", 100)}
	type record struct {
		name  string
		older bool
	}
	var records []record
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{{Reason: "archive_budget", Pick: func(c []securitylog.File, _ func(bool) int64) securitylog.Choice {
			if len(c) == 3 {
				return securitylog.Take(2, 0)
			}
			return securitylog.Take(0, 0)
		}}},
		Evict: func(e securitylog.Eviction) error {
			records = append(records, record{name: e.File.Name, older: e.Older})
			return nil
		},
	})
	if err != nil || !slices.Equal(records, []record{{"c.log.gz", true}, {"a.log.gz", false}, {"b.log.gz", false}}) {
		t.Fatalf("records %v, err %v", records, err)
	}
	if len(left) != 0 {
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
			return securitylog.Choice{}
		}
		return securitylog.Take(0, 0)
	}
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{{Reason: "first", Pick: pick}, {Reason: "second", Pick: pick}},
		Evict: func(securitylog.Eviction) error {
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
		Evict: func(e securitylog.Eviction) error {
			if e.File.Name == "old.log.gz" {
				return fmt.Errorf("describing old.log.gz: %w", fmt.Errorf("%w: not gzip", securitylog.ErrUnreadable))
			}
			evicted = append(evicted, e.File.Name)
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
			return securitylog.Take(securitylog.OldestOver(c, false, 150-kept(false)), 0)
		}}},
		Evict: func(e securitylog.Eviction) error {
			if e.File.Name == "a.log.gz" {
				return fmt.Errorf("%w: not gzip", securitylog.ErrUnreadable)
			}
			evicted = append(evicted, e.File.Name)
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

func TestTakeNegativePicksNothing(t *testing.T) {
	t.Parallel()
	if got := securitylog.Take(-1, 7); got != (securitylog.Choice{}) {
		t.Errorf("Take(-1, 7) = %v, want the zero Choice", got)
	}
	if got := securitylog.Take(0, 0); got == (securitylog.Choice{}) {
		t.Error("Take(0, 0) is the zero Choice, want a pick")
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
