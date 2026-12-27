// Lookups of a record whose Commit stopped waiting while the writer held it.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// The writer takes the record and is then held, as by a stalled disk. A lookup
// neither waits nor calls the record absent; once written it is found.
func TestLookupRefusesARecordStillWritten(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	mark := a.Mark()
	ctx, cancel := context.WithCancel(t.Context())
	committed := make(chan error, 1)
	go func() { committed <- a.Commit(ctx, Event{Kind: TransitionRejected, Transition: "x"}) }()
	entry := <-a.queue
	batch := a.take(nil, entry)
	cancel()
	if err := <-committed; !errors.Is(err, ErrTimedOut) {
		t.Fatalf("commit: %v, want %v", err, ErrTimedOut)
	}
	wanted := map[string]TransitionMatch{"x": {Kind: TransitionRejected, After: mark}}
	if traces, err := a.FindTransitions(t.Context(), wanted); !errors.Is(err, errUnsettled) {
		t.Errorf("a lookup beside the held writer: %v (%v), want %v", traces, err, errUnsettled)
	}
	other := map[string]TransitionMatch{"y": {Kind: TransitionRejected, After: mark}}
	if traces, err := a.FindTransitions(t.Context(), other); err != nil || traces["y"] != TraceAbsent {
		t.Errorf("a lookup of another record: %v (%v), want absent", traces, err)
	}
	a.settle(batch, a.write(batch, countedBatch))
	if traces, err := a.FindTransitions(t.Context(), wanted); err != nil || traces["x"] != TraceFound {
		t.Errorf("once written: %v (%v), want found", traces, err)
	}
	release()
}

// A record withdrawn before the writer took it never reaches the file.
func TestLookupPassesAWithdrawnRecord(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.Commit(ctx, Event{Kind: TransitionRejected, Transition: "x"}); !errors.Is(err, ErrTimedOut) {
		t.Fatalf("commit: %v, want %v", err, ErrTimedOut)
	}
	traces, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"x": {Kind: TransitionRejected}})
	if err != nil || traces["x"] != TraceAbsent {
		t.Errorf("traces %v (%v), want absent", traces, err)
	}
	release()
	if err := a.Close(t.Context()); !errors.Is(err, errRefused) {
		t.Errorf("a stop without that record: %v, want %v", err, errRefused)
	}
}

// A plain file damaged in the middle passes for a copy of the whole packed one
// by its ends; the lookup still finds the record that only the packed one holds.
func TestLookupReadsTheCopyOfADamagedFile(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
	shut(t, a)
	at := time.Now().Add(-time.Hour)
	var events []Event
	for range 200 {
		events = append(events, Event{Kind: RequestAdmitted, Time: at})
	}
	events[100] = Event{Kind: TransitionRejected, ID: "e", Transition: "x", Time: at}
	source := securitylog.RotatedName(filepath.Join(t.TempDir(), "audit.log"), at)
	seedEvents(t, source, events...)
	if _, err := pack(t.Context(), source, archive, unboundedArchive); err != nil {
		t.Fatal(err)
	}
	data := []byte(readText(t, source))
	for i := len(data) / 4; i < len(data)*3/4; i++ {
		data[i] = '\n'
	}
	if err := os.WriteFile(securitylog.RotatedName(path, at), data, 0o600); err != nil {
		t.Fatal(err)
	}
	traces, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"x": {Kind: TransitionRejected}})
	if err != nil || traces["x"] != TraceFound {
		t.Errorf("traces %v (%v), want found", traces, err)
	}
}
