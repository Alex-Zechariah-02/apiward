// A start that stopped before it had written every outcome that it owed: the next
// start writes the others, however late it comes.

package audit

import (
	"context"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"
)

func TestLateStartWritesTheOtherOutcomes(t *testing.T) {
	t.Parallel()
	const window = time.Minute
	crash := time.Now().Add(-10 * window)
	for name, tc := range map[string]struct {
		started time.Time // when the first start wrote
		written int       // the outcomes that it wrote
		rotated bool      // whether it began with a rotation
		kind    string    // its other record
		served  time.Time // when a request was forwarded in the next file, if any
	}{
		"some outcomes":         {started: crash.Add(5 * window), written: 2, kind: KindCheckpoint},
		"in the next file":      {started: crash.Add(5 * window), written: 2, rotated: true, kind: KindCheckpoint},
		"only a torn line":      {started: crash.Add(5 * window), kind: KindRecovered},
		"only an eviction":      {started: crash.Add(5 * window), kind: KindEvicted},
		"only a loss":           {started: crash.Add(5 * window), kind: "audit.loss"},
		"a clock set back":      {started: crash.Add(-5 * window), written: 2, kind: KindCheckpoint},
		"nothing else, rotated": {started: crash.Add(5 * window), rotated: true, kind: KindRecovered},
		"a clock set right":     {started: crash.Add(-5 * window), written: 4, kind: KindCheckpoint, served: crash.Add(window / 2)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			a := newLog(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
			if _, err := a.open(); err != nil {
				t.Fatal(err)
			}
			write := func(at time.Time, e Event) {
				entry := &auditEntry{event: a.stamp(e)}
				entry.event.Time = at
				if err := a.writeBatch([]*auditEntry{entry}, internalBatch); err != nil {
					t.Fatal(err)
				}
			}
			open := []string{NewRequestID(), NewRequestID(), NewRequestID(), NewRequestID()}
			for _, id := range open {
				write(crash, Event{Kind: RequestAdmitted, RequestID: id})
			}
			if tc.rotated {
				if err := a.rotate(); err != nil {
					t.Fatal(err)
				}
			}
			for _, id := range open[len(open)-tc.written:] {
				write(tc.started, Event{Kind: RequestUnknown, RequestID: id})
			}
			// A checkpoint names the chain's head.
			write(tc.started, Event{Kind: tc.kind, Digest: hex.EncodeToString(a.head[:])})
			if !tc.served.IsZero() {
				if err := a.rotate(); err != nil {
					t.Fatal(err)
				}
				write(tc.served, Event{Kind: RequestForwarded, RequestID: NewRequestID()})
			}
			if err := a.file.Close(); err != nil {
				t.Fatal(err)
			}
			b := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true, OutcomeWindow: window})
			if err := b.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			unknown, counted := map[string]int{}, uint64(0)
			for _, e := range logRecords(t, path, "") {
				switch e.Kind {
				case RequestUnknown:
					unknown[e.RequestID]++
				case "audit.reconciled":
					counted += e.Counts["outcome_unknown"]
				}
			}
			for _, id := range open {
				if unknown[id] != 1 {
					t.Errorf("request %s has %d outcomes, want one", id, unknown[id])
				}
			}
			if want := uint64(len(open) - tc.written); counted != want {
				t.Errorf("the second start counted %d outcomes, want %d", counted, want)
			}
		})
	}
}
