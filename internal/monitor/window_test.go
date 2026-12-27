// The bounded window of recent requests and live viewers.

package monitor

import (
	"fmt"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestFetchBoundedEventWindow(t *testing.T) {
	o := New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs)
	viewer := o.Subscribe()
	for i := range policy.DefaultWindow + 7 {
		o.Record(audit.Event{RequestID: fmt.Sprint(i), Decision: "reject", Stage: "ROUTE"})
	}
	events := o.Snapshot()
	if len(events) != policy.DefaultWindow || events[0].RequestID != fmt.Sprint(policy.DefaultWindow+6) || events[policy.DefaultWindow-1].RequestID != "7" {
		t.Fatalf("window bounds: %d %s %s", len(events), events[0].RequestID, events[len(events)-1].RequestID)
	}
	if dropped := o.TakeDropped(viewer); dropped != policy.DefaultWindow+7-QueueSize {
		t.Errorf("dropped %d", dropped)
	}
	if o.TakeDropped(viewer) != 0 {
		t.Fatal("drop count was not consumed")
	}
	o.Unsubscribe(viewer)
	o.Close()
	if o.Subscribe() != nil {
		t.Fatal("subscribed after shutdown")
	}
}

func TestCompleteAfterCountsLateDroppedRequest(t *testing.T) {
	start := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	fresh := New(time.Now(), 3, policy.DefaultAPIs)
	fresh.Record(audit.Event{RequestID: "first", Time: start.Add(time.Second), Decision: "forwarded"})
	fresh.Record(audit.Event{RequestID: "second", Time: start.Add(2 * time.Second), Decision: "forwarded"})
	if _, dropped := fresh.CompleteAfter(); dropped {
		t.Fatal("a ring that has dropped nothing reports a dropped request")
	}

	o := New(time.Now(), 3, policy.DefaultAPIs)
	for i, at := range []time.Duration{10, 1, 2, 3} {
		o.Record(audit.Event{RequestID: fmt.Sprint(i), Time: start.Add(at * time.Second), Decision: "forwarded"})
	}
	oldest, ringDropped := o.RetainedSince()
	if !ringDropped || !oldest.Equal(start.Add(time.Second)) {
		t.Fatalf("oldest held request started at %v, dropped %t; want %v, true", oldest, ringDropped, start.Add(time.Second))
	}
	latest, dropped := o.CompleteAfter()
	if !dropped || !latest.Equal(start.Add(10*time.Second)) {
		t.Fatalf("complete after %v, dropped %t; want %v, true", latest, dropped, start.Add(10*time.Second))
	}
}
