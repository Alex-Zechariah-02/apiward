// The eviction pass: a file the pass cannot describe stays, still counts
// against its folder's budget and never stops the other evictions; any
// other failure ends the pass; the rules run in order.

package securitylog_test

import (
	"context"
	"errors"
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
		Evict: func(files []securitylog.File, at int, _ string, _ securitylog.Choice) error {
			if files[at].Name == "old.log.gz" {
				return securitylog.Unreadable{Err: errors.New("not gzip")}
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
		Evict: func(_ []securitylog.File, _ int, reason string, _ securitylog.Choice) error {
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
	pass.Evict = func(_ []securitylog.File, _ int, reason string, _ securitylog.Choice) error {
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
