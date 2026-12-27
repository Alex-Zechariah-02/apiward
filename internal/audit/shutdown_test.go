// Audit close helpers, drain and acceptance boundary.

package audit

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every event accepted before the close begins is written, in order, however
// many wait behind the writer: one, a few, more than a batch, a full queue.
// From the moment the close begins no producer can register, but one that did
// still hands its records over. The close does not return before that producer
// has returned and the writer has written everything, and then reports success.
func TestAuditCloseDrainsAcceptedEvents(t *testing.T) {
	for _, n := range []int{1, 5, BatchSize + 1, AuditQueueSize} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			a, release := heldAudit(t)
			// Records may fill only RecordRoom places, so a full queue holds
			// acknowledged events in the rest; the records go first.
			commits := max(min(2, n-1), n-RecordRoom(AuditQueueSize))
			for i := range n - commits {
				a.Record(Event{Kind: "request.rejected", RequestID: strconv.Itoa(i)})
			}
			acks := make(chan error, commits)
			for i := range commits {
				go func() {
					acks <- a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: fmt.Sprintf("commit-%d", i)})
				}()
			}
			waitFor(t, time.Now().Add(5*time.Second), "every event queued", func() bool { return a.accepted.Load() == uint64(n) })
			if a.lost.Load() != 0 {
				t.Fatalf("%d events refused before the close", a.lost.Load())
			}

			if !a.Register() {
				t.Fatal("an open log refused a producer")
			}
			closed := make(chan error, 1)
			go func() { closed <- a.Close(context.Background()) }()
			waitFor(t, time.Now().Add(5*time.Second), "the close to begin", func() bool { return isClosing(a) })
			if a.Register() {
				t.Fatal("a producer registered after the close began")
			}
			// A full queue has no room for the late record, which is then counted.
			loss := uint64(0)
			if n == AuditQueueSize {
				loss = 1
			}
			a.Record(Event{Kind: "request.rejected", RequestID: "late"})
			if a.lost.Load() != loss || a.accepted.Load() != uint64(n)+1-loss {
				t.Fatalf("after the close began: lost %d, accepted %d", a.lost.Load(), a.accepted.Load())
			}
			a.Release()
			select {
			case err := <-closed:
				t.Fatalf("close returned %v while the writer was held", err)
			default:
			}

			release()
			if err := <-closed; err != nil {
				t.Fatalf("close: %v", err)
			}
			for range commits {
				if err := <-acks; err != nil {
					t.Fatalf("acknowledgement: %v", err)
				}
			}
			events := fileEvents(t, a.path)
			if len(events) != n+1 || lossCounted(events) != loss {
				t.Fatalf("%d records (loss %d), want %d and a loss of %d", len(events), lossCounted(events), n+1, loss)
			}
			next, written := 0, map[string]int{}
			for i, e := range events {
				switch {
				case e.Kind == "audit.loss":
				case e.RequestID == "late":
					if i != len(events)-1 {
						t.Fatalf("the late record is at place %d of %d", i, len(events))
					}
				case strings.HasPrefix(e.RequestID, "commit-"):
					written[e.RequestID]++
				case e.RequestID != strconv.Itoa(next):
					t.Fatalf("record %q where %d was due", e.RequestID, next)
				default:
					next++
				}
			}
			if next != n-commits || len(written) != commits {
				t.Fatalf("%d recorded and %d acknowledged events, want %d and %d", next, len(written), n-commits, commits)
			}
			for i := range commits {
				id := fmt.Sprintf("commit-%d", i)
				if written[id] != 1 {
					t.Fatalf("%s written %d times", id, written[id])
				}
			}
		})
	}
}

// Producers racing the close neither panic nor hang, and the boundary is
// exact: whoever registered in time has every record written or counted, every
// acknowledged event is written once and every refused one is absent, and the
// close is clean, as nothing comes after the last producer.
func TestAuditCloseAcceptanceBoundary(t *testing.T) {
	for round := range 20 {
		a, release := heldAudit(t)
		release()
		const producers = 8
		var recordings atomic.Int64
		acknowledged, refused := make([][]string, producers), make([][]string, producers)
		var wg sync.WaitGroup
		submit := func(p, i int) {
			if p%2 == 1 {
				recordings.Add(1)
				a.Record(Event{Kind: "request.rejected", RequestID: fmt.Sprintf("r-%d-%d", p, i)})
				return
			}
			id := fmt.Sprintf("c-%d-%d", p, i)
			switch err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: id}); {
			case err == nil:
				acknowledged[p] = append(acknowledged[p], id)
			case errors.Is(err, errQueueFull):
				refused[p] = append(refused[p], id)
			default:
				t.Errorf("Commit %s: %v", id, err)
			}
		}
		for p := range producers {
			wg.Go(func() {
				for i := 0; a.Register(); i++ {
					submit(p, i)
					a.Release()
				}
			})
		}
		waitFor(t, time.Now().Add(10*time.Second), "traffic", func() bool { return a.accepted.Load() >= 500 })
		// A long bound, as a slow disk can hold the writer; TestAuditCloseTimeout checks the bound.
		a.Drain(time.Now().Add(time.Minute))
		err := a.Close(context.Background())
		wg.Wait()
		if err != nil {
			t.Fatalf("round %d: close: %v", round, err)
		}

		events := fileEvents(t, a.path)
		written := map[string]int{}
		recorded := int64(0)
		for _, e := range events {
			written[e.RequestID]++
			if strings.HasPrefix(e.RequestID, "r-") {
				recorded++
			}
		}
		if a.accepted.Load() != a.written.Load() || uint64(len(events))-lossRecords(events) != a.accepted.Load() {
			t.Fatalf("round %d: accepted %d, written %d, records %d", round, a.accepted.Load(), a.written.Load(), len(events))
		}
		for p := range producers {
			for _, id := range acknowledged[p] {
				if written[id] != 1 {
					t.Fatalf("round %d: acknowledged %s written %d times", round, id, written[id])
				}
			}
			for _, id := range refused[p] {
				if written[id] != 0 {
					t.Fatalf("round %d: refused %s written", round, id)
				}
			}
		}
		for id, n := range written {
			if id != "" && n != 1 {
				t.Fatalf("round %d: %s written %d times", round, id, n)
			}
		}
		if counted := recorded + int64(lossCounted(events)); counted != recordings.Load() {
			t.Fatalf("round %d: %d written + %d counted, want %d recorded events", round, recorded, lossCounted(events), recordings.Load())
		}
	}
}
