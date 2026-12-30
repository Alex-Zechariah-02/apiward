// Records of a cut line that must not count, or that come in another order.
package audit

import (
	"bytes"
	"testing"

	logtest "github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// torn writes a batch whose trailer a crash cut by n bytes and the next start ended
// with a newline, and returns the offset of the cut line.
func torn(l *logtest.Log, n int, events ...logtest.Event) int64 {
	at := l.Batch(events...)
	cut := at.Start + int64(bytes.LastIndexByte(l.Content()[at.Start:at.End-1], '\n')) + 1
	l.Cut(n)
	l.Raw("\n")
	l.Run(9)
	return cut
}

func TestClaimOfAnUnfinishedBatch(t *testing.T) {
	l := logtest.NewLog(9)
	cut := torn(l, 9, logtest.Closed())
	l.Open(logtest.Torn(logtest.Active, cut))
	checkLog(t, l, BatchCorrupt, BatchIncomplete)
}

func TestClaimOfAnExcludedBatch(t *testing.T) {
	l := logtest.NewLog(9)
	cut := torn(l, 9, logtest.Closed())
	at := l.Batch(logtest.Torn(logtest.Active, cut))
	f := l.Rotate()
	l.Run(9)
	l.Batch(logtest.Replaced(reasonSync, f.Name, at.Start))
	x := NewExclusions(logtest.Active)
	if _, err := x.Startup(bytes.NewReader(l.Content()), logtest.Active); err != nil {
		t.Fatal(err)
	}
	compareReaders(t, f.Content, f.Name, Link{}, x, BatchCorrupt, BatchExcluded)
}

// A cut line is the last one of its run, so a record cannot name one before that.
func TestClaimInsideARun(t *testing.T) {
	l := logtest.NewLog(9)
	l.Batch(logtest.Closed())
	l.Run(9)
	first := l.Batch(logtest.Unknown("a"))
	l.Batch(logtest.Unknown("b"))
	l.Run(9)
	l.Batch(logtest.Torn(logtest.Active, first.Start))
	checkLog(t, l, BatchWhole, BatchWhole, BatchWhole, BatchWhole)
}

func TestClaimsNewestFirst(t *testing.T) {
	l := logtest.NewLog(9)
	older := torn(l, 9, logtest.Closed())
	newer := torn(l, 9, logtest.Event{Kind: KindLoss})
	l.Batch(logtest.Torn(logtest.Active, newer), logtest.Torn(logtest.Active, older))
	checkLog(t, l, BatchIncomplete, BatchIncomplete, BatchWhole)
}

func TestClaimOnALaterBatch(t *testing.T) {
	l := logtest.NewLog(9)
	l.Batch(logtest.Torn(logtest.Active, 500))
	l.Run(9)
	at := l.Batch(logtest.Unknown("a"))
	l.Run(9)
	l.Batch(logtest.Unknown("b"))
	if at.Start > 500 || at.End <= 500 {
		t.Fatalf("the record names no byte of %+v", at)
	}
	checkLog(t, l, BatchWhole, BatchWhole, BatchWhole)
}

func TestClaimOnAnotherFile(t *testing.T) {
	l := logtest.NewLog(9)
	at := l.Batch(logtest.Closed())
	l.Run(9)
	l.Batch(logtest.Torn("audit-2026-12-27T00-00-00.000.log", at.Start))
	checkLog(t, l, BatchWhole, BatchWhole)
}

// Claims cost no more than the batches they stand in: one on an offset ahead is
// not kept, and those on one offset stay in the order of their batches.
func TestClaimsKept(t *testing.T) {
	const runs = 50
	for name, tc := range map[string]struct {
		offset int64
		kept   int
	}{"ahead": {1 << 40, 0}, "behind": {0, runs - 1}} {
		l := logtest.NewLog(9)
		for range runs {
			l.Batch(logtest.Torn(logtest.Active, tc.offset))
			l.Run(9)
		}
		r := NewBatchReader(bytes.NewReader(l.Content()), logtest.Active, Link{}, NewExclusions(logtest.Active))
		if _, err := r.ready(); err != nil {
			t.Fatal(err)
		}
		if len(r.queue) != runs || len(r.cuts) != tc.kept {
			t.Fatalf("%s: %d batches and %d claims, want %d and %d", name, len(r.queue), len(r.cuts), runs, tc.kept)
		}
		for i, c := range r.cuts {
			if c.after != r.queue[i+1] {
				t.Fatalf("%s: claim %d is not the one of batch %d", name, i, i+1)
			}
		}
	}
}
