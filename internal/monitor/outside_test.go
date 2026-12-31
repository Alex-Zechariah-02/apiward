// The pre-decode filter: a search that leaves records outside the filter out
// before decoding gives the answers a full decoding of every record gives.

package monitor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// final reports whether kind is one of the request's final record kinds, the
// kinds walk.request looks at.
func final(kind string) bool {
	switch kind {
	case audit.RequestForwarded, audit.RequestRejected, audit.RequestUnknown, audit.RequestPreflight:
		return true
	}
	return false
}

// differs reports whether raw is a plain text member that filter leaves out:
// a member with an escape, or one that is no text, proves nothing here.
func differs(raw json.RawMessage, filter string) bool {
	var value string
	return filter != "" && len(raw) > 0 && bytes.IndexByte(raw, '\\') < 0 && json.Unmarshal(raw, &value) == nil && value != filter
}

func TestOutsideMatchesTheFilter(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	base := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	at := func(n int) string {
		return base.Add(time.Duration(n) * time.Second).Format(time.RFC3339Nano)
	}
	esc := string([]byte{92})
	// Subjects: another one, none, one with an escape, a number and one that
	// holds "alice"; also a module named subject, a path holding "alice", a
	// status that is text, a record without a request ID and other times.
	lines := []string{
		`{"schema":0,"event_id":"e-1","time":"` + at(1) + `","seq":1,"kind":"request.forwarded","request_id":"r-1","subject":"bob","operation":"read-a","decision":"forwarded","status":200,"method":"GET","path":"/a/1"}`,
		`{"schema":0,"event_id":"e-2","time":"` + at(2) + `","seq":2,"kind":"request.rejected","request_id":"r-2","operation":"write-b","decision":"reject","status":403,"method":"GET","path":"/a/2"}`,
		`{"schema":0,"event_id":"e-3","time":"` + at(3) + `","seq":3,"kind":"request.forwarded","request_id":"r-3","subject":"ali` + esc + `u0063e","operation":"read-a","decision":"forwarded","status":200,"method":"GET","path":"/a/3"}`,
		`{"schema":0,"event_id":"e-4","time":"` + at(4) + `","seq":4,"kind":"request.rejected","request_id":"r-4","subject":"alice","operation":"read-a","decision":"reject","status":403,"method":"GET","path":"/a/4"}`,
		`{"schema":0,"event_id":"e-5","time":"` + at(4) + `","seq":5,"kind":"request.rejected","request_id":"r-5","subject":42,"operation":"wri` + esc + `u0074e-b","decision":"reject","status":403,"method":"GET","path":"/a/5"}`,
		`{"schema":0,"event_id":"adm-1","time":"` + at(5) + `","seq":6,"kind":"admin.read","path":"/admin/status"}`,
		`{"schema":0,"event_id":"e-6","time":"` + at(5) + `","seq":7,"kind":"request.preflight","request_id":"r-6","modules":{"subject":"eve"},"subject":"alice","operation":"write-b","decision":"allowed","status":200,"method":"OPTIONS","path":"/a/6"}`,
		`{"schema":0,"event_id":"e-7","time":"` + at(6) + `","seq":8,"kind":"request.forwarded","request_id":"r-7","subject":"malice","operation":"read-a","decision":"forwarded","status":200,"method":"GET","path":"/users/alice/profile"}`,
		`{"schema":0,"event_id":"e-8","time":"` + at(7) + `","seq":9,"kind":"request.outcome_unknown","request_id":"r-8","subject":"alice","operation":"read-a","decision":"unknown","status":200,"method":"GET","path":"/a/8"}`,
		`{"schema":0,"event_id":"e-9","time":"` + at(8) + `","seq":10,"kind":"request.rejected","request_id":"r-9","subject":"ali` + esc + `u0063e","operation":"r` + esc + `u0065ad-a","status":"oops","method":"GET","path":"/a/9"}`,
		`{"schema":0,"event_id":"e-10","time":"` + at(9) + `","seq":11,"kind":"request.rejected","request_id":"r-10","subject":"bob","operation":"read-a","status":"oops","method":"GET","path":"/a/10"}`,
		`{"schema":0,"event_id":"e-11","time":"` + at(10) + `","seq":12,"kind":"request.rejected","subject":"bob","operation":"write-b","decision":"reject","status":403,"method":"GET","path":"/a/11"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// want is the answer of decoding every record whole. A damaged record is
	// counted while it can still belong to the filter: the damaged records
	// hide their subject and operation from member, so only a missing request
	// ID or the time keeps one out.
	want := func(query Query) ([]RequestView, int) {
		items, unreadable := []RequestView{}, 0
		for i := range slices.Backward(lines) {
			text := []byte(lines[i])
			var event audit.Event
			if decodeRecord(text, &event) {
				if final(event.Kind) {
					if view := View(event); query.matches(view) {
						items = append(items, view)
					}
				}
				continue
			}
			var probe struct {
				Kind      string          `json:"kind"`
				Time      time.Time       `json:"time"`
				RequestID string          `json:"request_id"`
				Subject   json.RawMessage `json:"subject"`
				Operation json.RawMessage `json:"operation"`
			}
			if json.Unmarshal(text, &probe) != nil || !final(probe.Kind) || query.ref != "" && probe.RequestID != query.ref {
				continue
			}
			inRange := (query.from.IsZero() || !probe.Time.Before(query.from)) && (query.to.IsZero() || probe.Time.Before(query.to))
			if probe.RequestID != "" && (!inRange || differs(probe.Subject, query.subject) || differs(probe.Operation, query.operation)) {
				continue
			}
			unreadable++
		}
		return items, unreadable
	}
	from, to := base.Add(4*time.Second), base.Add(8*time.Second)
	for _, query := range []Query{
		{},
		{Filter: Filter{subject: "alice"}},
		{Filter: Filter{operation: "read-a"}},
		{Filter: Filter{operation: "write-b"}},
		{from: from},
		{to: to},
		{Filter: Filter{subject: "alice", operation: "read-a"}},
		{Filter: Filter{subject: "alice"}, from: from},
		{Filter: Filter{subject: "alice"}, to: to},
		{Filter: Filter{operation: "read-a"}, from: from},
		{Filter: Filter{operation: "read-a"}, to: to},
		{from: from, to: to},
		{Filter: Filter{subject: "alice", operation: "read-a"}, from: from, to: to},
	} {
		items, unreadable := want(query)
		result, err := searchPaths(t.Context(), []string{path}, nil, query, 100, PageScan)
		if err != nil || result.Next != nil || result.Gap || result.Unreadable != unreadable || !reflect.DeepEqual(result.Items, items) {
			t.Errorf("%+v: %d items, unreadable %d, next %+v, gap %t (%v); want %d items, unreadable %d",
				query, len(result.Items), result.Unreadable, result.Next, result.Gap, err, len(items), unreadable)
		}
	}
}

// Damaged records the filter can still reach are decoded and counted: one
// without a request ID and one whose subject is a number.
func TestOutsideCountsDamagedRecords(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	lines := []string{
		`{"schema":0,"event_id":"e-1","time":"2026-11-02T09:00:01Z","seq":1,"kind":"request.forwarded","request_id":"r-1","subject":"alice","operation":"read-a","decision":"forwarded","status":200}`,
		`{"schema":0,"event_id":"e-2","time":"2026-11-02T09:00:02Z","seq":2,"kind":"request.rejected","subject":"bob","operation":"write-b","decision":"reject","status":403}`,
		`{"schema":0,"event_id":"e-3","time":"2026-11-02T09:00:03Z","seq":3,"kind":"request.rejected","request_id":"r-3","subject":42,"operation":"write-b","decision":"reject","status":403}`,
		`{"schema":0,"event_id":"e-4","time":"2026-11-02T09:00:04Z","seq":4,"kind":"request.forwarded","request_id":"r-4","subject":"bob","operation":"read-a","status":"oops"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := searchPaths(t.Context(), []string{path}, nil, Query{Filter: Filter{subject: "alice"}}, 100, PageScan)
	if err != nil || len(result.Items) != 1 || result.Items[0].RequestID != "r-1" || result.Unreadable != 2 {
		t.Fatalf("items %v, unreadable %d (%v); want r-1 and 2 unreadable", refsOf(result.Items), result.Unreadable, err)
	}
}
