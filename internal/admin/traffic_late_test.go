// The traffic summary stays incomplete when the window dropped a request
// that ended inside the asked-for time, even if older requests are still kept.

package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestTrafficIncompleteAfterLateDrop(t *testing.T) {
	s := testServer(openController(t))
	now := time.Now().UTC()
	s.observations = monitor.New(now.Add(-5 * time.Minute), s.observations.Window(), policy.DefaultAPIs)
	late := now.Add(-10 * time.Second)
	s.observations.Record(audit.Event{RequestID: "late", Time: late, Decision: "forwarded", Status: http.StatusOK})
	for i := range s.observations.Window() {
		s.observations.Record(audit.Event{RequestID: fmt.Sprint(i), Time: now.Add(-90 * time.Second), Decision: "forwarded", Status: http.StatusOK})
	}
	reply := httptest.NewRecorder()
	s.handleTraffic(reply, httptest.NewRequest(http.MethodGet, "/admin/traffic?window=60", nil), caller{})
	var answer struct {
		CoversFrom time.Time `json:"covers_from"`
		Complete   bool      `json:"complete"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
		t.Fatalf("traffic: %d %s", reply.Code, reply.Body)
	}
	if answer.Complete || answer.CoversFrom.Before(late) {
		t.Fatalf("covers from %v, complete %t after dropping a request of %v", answer.CoversFrom, answer.Complete, late)
	}
}

func TestTrafficDroppedAtTrialBoundary(t *testing.T) {
	t.Run("dropped at exact trial second advances covers_from past it", func(t *testing.T) {
		s := testServer(openController(t))
		now := time.Now().UTC().Truncate(time.Second)
		boundary := now.Add(-10 * time.Second)
		s.observations = monitor.New(now.Add(-5 * time.Minute), s.observations.Window(), policy.DefaultAPIs)
		s.observations.Record(audit.Event{RequestID: "at-boundary", Time: boundary, Decision: "forwarded", Status: http.StatusOK})
		for i := range s.observations.Window() {
			s.observations.Record(audit.Event{RequestID: fmt.Sprint(i), Time: now.Add(-90 * time.Second), Decision: "forwarded", Status: http.StatusOK})
		}
		reply := httptest.NewRecorder()
		s.handleTraffic(reply, httptest.NewRequest(http.MethodGet, "/admin/traffic?window=60", nil), caller{})
		var answer struct {
			CoversFrom time.Time `json:"covers_from"`
			Complete   bool      `json:"complete"`
		}
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
			t.Fatalf("traffic: %d %s", reply.Code, reply.Body)
		}
		if answer.Complete {
			t.Fatalf("complete = true after dropping at %v, want false", boundary)
		}
		// Must be strictly greater at millisecond precision (JS Date.parse).
		if answer.CoversFrom.UnixMilli() <= boundary.UnixMilli() {
			t.Fatalf("covers_from %v (ms=%d) <= dropped boundary %v (ms=%d)", answer.CoversFrom, answer.CoversFrom.UnixMilli(), boundary, boundary.UnixMilli())
		}
	})
	t.Run("dropped within first millisecond advances covers_from to next millisecond", func(t *testing.T) {
		s := testServer(openController(t))
		now := time.Now().UTC().Truncate(time.Second)
		boundary := now.Add(-10 * time.Second)
		subMs := boundary.Add(500 * time.Microsecond)
		s.observations = monitor.New(now.Add(-5 * time.Minute), s.observations.Window(), policy.DefaultAPIs)
		s.observations.Record(audit.Event{RequestID: "sub-ms", Time: subMs, Decision: "forwarded", Status: http.StatusOK})
		for i := range s.observations.Window() {
			s.observations.Record(audit.Event{RequestID: fmt.Sprint(i), Time: now.Add(-90 * time.Second), Decision: "forwarded", Status: http.StatusOK})
		}
		reply := httptest.NewRecorder()
		s.handleTraffic(reply, httptest.NewRequest(http.MethodGet, "/admin/traffic?window=60", nil), caller{})
		var answer struct {
			CoversFrom time.Time `json:"covers_from"`
			Complete   bool      `json:"complete"`
		}
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
			t.Fatalf("traffic: %d %s", reply.Code, reply.Body)
		}
		if answer.Complete {
			t.Fatalf("complete = true after dropping at %v, want false", subMs)
		}
		if answer.CoversFrom.UnixMilli() <= boundary.UnixMilli() {
			t.Fatalf("covers_from %v (ms=%d) <= boundary %v (ms=%d)", answer.CoversFrom, answer.CoversFrom.UnixMilli(), boundary, boundary.UnixMilli())
		}
	})
	t.Run("clean start with no drops covers inclusive boundary", func(t *testing.T) {
		s := testServer(openController(t))
		now := time.Now().UTC()
		s.observations = monitor.New(now.Add(-2 * time.Minute), s.observations.Window(), policy.DefaultAPIs)
		reply := httptest.NewRecorder()
		s.handleTraffic(reply, httptest.NewRequest(http.MethodGet, "/admin/traffic?window=60", nil), caller{})
		var answer struct {
			CoversFrom time.Time `json:"covers_from"`
			Complete   bool      `json:"complete"`
		}
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
			t.Fatalf("traffic: %d %s", reply.Code, reply.Body)
		}
		if !answer.Complete {
			t.Fatalf("complete = false for clean started process, want true")
		}
	})
}
