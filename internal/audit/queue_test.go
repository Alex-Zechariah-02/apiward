// The writer's bounded queue.

package audit

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// The writer's queue is bounded: with the writer unable to keep up, an
// admission that cannot be queued is refused at once, and one that is queued
// but never written times out; neither is acknowledged.
func TestAuditQueueIsBounded(t *testing.T) {
	a := &AuditLog{boot: "test", queue: make(chan *auditEntry, 1), done: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := a.Commit(ctx, Event{Kind: "request.admitted"}); !errors.Is(err, ErrTimedOut) {
		t.Fatalf("queued but unwritten: %v", err)
	}
	if err := a.Commit(context.Background(), Event{Kind: "request.admitted"}); !errors.Is(err, errAuditFailed) || !errors.Is(err, errQueueFull) {
		t.Fatalf("queue full: %v", err)
	}
	a.Record(Event{Kind: "request.rejected"})
	if a.lost.Load() != 1 {
		t.Fatalf("lost %d, want 1", a.lost.Load())
	}
}

// Events nobody waits for, such as refused requests, fill at most three
// quarters of the queue: with the writer stalled, a flood of them is counted
// as lost and an admission is still queued.
func TestAuditQueueKeepsRoomForAcknowledged(t *testing.T) {
	a := &AuditLog{boot: "test", queue: make(chan *auditEntry, 8), done: make(chan struct{})}
	for range 8 {
		a.Record(Event{Kind: "request.rejected"})
	}
	if len(a.queue) != 6 || a.lost.Load() != 2 {
		t.Fatalf("queued %d, lost %d; want 6 and 2", len(a.queue), a.lost.Load())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := a.Commit(ctx, Event{Kind: "request.admitted"}); !errors.Is(err, ErrTimedOut) {
		t.Fatalf("an admission behind a flood of records was not queued: %v", err)
	}
}

// Concurrent records cannot share the last free place before the reserved
// quarter: exactly one of a burst arriving at that place is queued.
func TestAuditQueueReserveHoldsUnderConcurrentRecords(t *testing.T) {
	t.Parallel()
	const capacity, burst = 1024, 256
	room := RecordRoom(capacity)
	for trial := range 50 {
		a := &AuditLog{boot: "test", queue: make(chan *auditEntry, capacity), done: make(chan struct{})}
		for range room - 1 {
			a.Record(Event{Kind: "request.rejected"})
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range burst {
			wg.Go(func() {
				<-start
				a.Record(Event{Kind: "request.rejected"})
			})
		}
		close(start)
		wg.Wait()
		if len(a.queue) != room || a.lost.Load() != burst-1 {
			t.Fatalf("trial %d: queued %d, lost %d; want %d and %d", trial, len(a.queue), a.lost.Load(), room, burst-1)
		}
	}
}

// Places the writer has settled are free again: a stalled-then-drained queue
// accepts as many records as before.
func TestAuditQueueReusesTakenPlaces(t *testing.T) {
	t.Parallel()
	a, _ := heldAudit(t)
	a.queue = make(chan *auditEntry, 8)
	room := RecordRoom(cap(a.queue))
	for round := range 3 {
		for range room {
			a.Record(Event{Kind: "request.rejected"})
		}
		if len(a.queue) != room || a.lost.Load() != 0 {
			t.Fatalf("round %d: queued %d, lost %d; want %d and 0", round, len(a.queue), a.lost.Load(), room)
		}
		batch := a.fill(nil)
		if a.claim(room) {
			t.Fatalf("round %d: a place was free before its record was saved", round)
		}
		if err := a.write(batch, countedBatch); err != nil {
			t.Fatal(err)
		}
		a.settle(batch, nil)
	}
}

// A producer that was told finds its place free, also while others of the batch
// still wait for their answer.
func TestAnsweredCommitFreesItsPlace(t *testing.T) {
	t.Parallel()
	a := &AuditLog{}
	batch := []*auditEntry{{done: make(chan error)}, {done: make(chan error)}}
	a.places.Store(int64(len(batch)))
	go a.settle(batch, nil)
	if err := <-batch[0].done; err != nil || a.places.Load() != 0 {
		t.Errorf("first answer %v with %d places held, want none", err, a.places.Load())
	}
	if err := <-batch[1].done; err != nil {
		t.Error(err)
	}
}

// A cut never splits a UTF-8 sequence, and text within the bound is kept whole.
func TestCutKeepsWholeCharacters(t *testing.T) {
	long := strings.Repeat("é", MaxLoggedPath)
	cut := Cut(long, MaxLoggedPath)
	if !utf8.ValidString(cut) || len(cut) != MaxLoggedPath || !strings.HasPrefix(long, cut) {
		t.Fatalf("cut %d bytes, valid %v", len(cut), utf8.ValidString(cut))
	}
	odd := "/" + long
	if cut := Cut(odd, MaxLoggedPath); !utf8.ValidString(cut) || len(cut) != MaxLoggedPath-1 {
		t.Fatalf("a bound inside a character: %d bytes, valid %v", len(cut), utf8.ValidString(cut))
	}
	if Cut("/short", MaxLoggedPath) != "/short" {
		t.Fatal("text within the bound was changed")
	}
}
