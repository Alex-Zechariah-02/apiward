// The records that the state machine's model counts: those of closed batches.
package audit

import (
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// A crash can leave the records of a batch without its trailer; only a closed
// batch, and the claim that it holds, counts.
func TestModelCountsClosedBatches(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Admitted("a"))
	l.Open(audittest.Forwarded("a"))
	l.Run(9)
	l.Batch(audittest.Admitted("b"))
	cut := l.Batch(audittest.Admitted("c")).Start
	l.Open(audittest.Admitted("d"))
	r := audittest.NewLog(9)
	r.Batch(audittest.Replaced(reasonSync, "audit-1.log", cut))
	r.Open(audittest.Replaced(reasonRotation, "audit-1.log", 0))
	e := audittest.NewLog(9)
	e.Batch(audittest.Admitted("e"))
	e.Open(audittest.Admitted("f"))
	v := view{
		"audit-1.log": parse(l.Content(), placeLive, l.Size()),
		"audit-2.log": parse(e.Content(), placeLive, e.Size()),
		"audit.log":   parse(r.Content(), placeActive, r.Size()),
	}
	files := []string{"audit-1.log", "audit-2.log", "audit.log"}
	ids := func(lines []line) (ids []string) {
		for _, record := range lines {
			ids = append(ids, record.ID)
		}
		return ids
	}
	f, g := v["audit-1.log"], v["audit-2.log"]
	want := append(ids(f.lines[:2]), ids(f.lines[3:5])...)
	if got := ids(retained(v, files, "audit-1.log")); !slices.Equal(got, want) {
		t.Fatalf("the model counts %v of audit-1.log, want %v", got, want)
	}
	if got, want := ids(retained(v, files, "audit-2.log")), ids(g.lines[:2]); !slices.Equal(got, want) {
		t.Fatalf("the model counts %v of audit-2.log, want %v", got, want)
	}
}

// A start ends a cut trailer with a newline and names it: its batch still does not count.
func TestModelLeavesOutARepairedTrailer(t *testing.T) {
	t.Parallel()
	for name, last := range map[string]audittest.Event{"outcome": audittest.Forwarded("a"), "end of the run": audittest.Closed()} {
		l := audittest.NewLog(9)
		l.Batch(audittest.Admitted("a"))
		cut := torn(l, 1, last)
		l.Batch(audittest.Torn("audit.log", cut))
		data := l.Content()
		v := view{"audit-1.log": parse(data, placeLive, l.Size()), "audit.log": parse(nil, placeActive, 0)}
		all := v["audit-1.log"].lines
		want := append(slices.Clone(all[:2]), all[len(all)-2:]...)
		if got := retained(v, []string{"audit-1.log", "audit.log"}, "audit-1.log"); !slices.Equal(got, want) {
			t.Errorf("%s: the model counts %d records, want %d", name, len(got), len(want))
		}
	}
}
