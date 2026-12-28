// Reader limits, byte accounting, decoder agreement and throughput.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	logtest "github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func TestLineDecode(t *testing.T) {
	for _, schema := range []int{9, 10} {
		l := logtest.NewLog(schema)
		l.Open(logtest.Admitted("a"))
		prefix := strings.TrimSuffix(string(l.Content()), `,"request_id":"a"}`+"\n")
		for _, tail := range []string{`,"request_id":"a"}`, `,"request_id":"a","method":"GET","path":"/kind","note":"Run"}`, `,"request_id":"a","KIND":"audit.closed"}`, `,"request_id":"a","Seq" :7}`, `,"request_id":"a","at":{"kind":"audit.closed"}}`, `,"status":200,"request_id":"later"}`, `,"request_id":"a","request_id":"b"}`, `,"request_id":"a","broken":}`, `,"request_id":"a","transition":"x"}`, `,"kind":"audit.closed"}`, `,"request_id":"\u0061"}`, `,"request_id":"a","part":1,"parts":2}`, `,"request_id":"a","reason":"no_role"}`, `,"request_id":"a","reason" : 1}`, `,"request_id":"a","REASON":{}}`, `,"request_id":"a","offset":"x"}`, `,"request_id":"a","previous_sha256":1}`, `,"request_id":"a","Delivery_ID":1}`, `,"request_id":"a","ſummary_id":1}`, ",\"request_id\":\"a\xff\"}"} {
			text := []byte(prefix + tail)
			var got Line
			got.decode(text, 0, int64(len(text)+1), "")
			var e envelope
			err := json.Unmarshal(text, &e)
			if got.Damaged != (err != nil) || err == nil && (got.Kind != e.Kind || got.RequestID != e.RequestID || got.Seq != e.Seq || !got.Time.Equal(e.Time) || e.Transition != "" && got.Control == nil || e.Part > 0 && got.Control == nil) {
				t.Errorf("tail %s: %+v, want %+v (%v)", tail, got, e, err)
			}
		}
		// The usual members of a request take the short way.
		var short Line
		if !short.lead([]byte(prefix+`,"request_id":"a","decision":"denied","reason":"no_role","checks":[{"stage":"AUTHZ","status":"failed"}]}`), "") {
			t.Errorf("schema %d: the record of a request goes through encoding/json", schema)
		}
	}
	var got Line
	if got.decode([]byte(`{"schema":9,"event_id":"abc","time":"2026-12-28T00:00:00Z","seq":1,"kind":"request.forwarded"}`), 0, 100, ""); !got.Damaged {
		t.Errorf("a record of schema 9 whose ID names no run: %+v, want it damaged", got)
	}
}

func TestWindowBudget(t *testing.T) {
	l := logtest.NewLog(9)
	events := slicesOfEvents(96, 50000)
	l.Batch(events...)
	data := l.Content()
	for _, end := range []int64{l.Size(), l.Size() - 1, l.Size() / 2} {
		file := &countedLog{Reader: bytes.NewReader(data)}
		w := NewBatchWindows(file, "log", l.Size(), Link{}, NewExclusions(""))
		out, err := w.Read(end, 4<<20, l.Size())
		if err != nil || out.Short || out.Next != 0 || out.Bytes != int64(file.read) || out.Bytes != l.Size() || len(out.Batches) != 1 || out.Batches[0].State != BatchWhole {
			t.Fatalf("cursor %d: %+v, read %d %v", end, out, file.read, err)
		}
		file.read = 0
		out, err = w.Read(end, 4<<20, l.Size()-1)
		if err != nil || !out.Short || out.Next >= end || len(out.Batches) != 0 || out.Bytes != int64(file.read) || out.Bytes >= l.Size() {
			t.Fatalf("short at %d: %+v read %d %v", end, out, file.read, err)
		}
	}
}

func slicesOfEvents(n, size int) []logtest.Event {
	events := make([]logtest.Event, n)
	pad := `"request_id":"one","pad":"` + strings.Repeat("x", size) + `"`
	for i := range events {
		events[i] = logtest.Event{Kind: RequestAdmitted, Members: pad}
	}
	return events
}

func TestReaderLimits(t *testing.T) {
	l := logtest.NewLog(9)
	l.Open(slicesOfEvents(4*MaxBatchRecords, 50)...)
	r := NewBatchReader(bytes.NewReader(l.Content()), "log", Link{}, NewExclusions(""))
	n := 0
	for {
		b, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || b.State != BatchCorrupt || len(b.Lines) > MaxBatchRecords {
			t.Fatalf("overlong group: %v %v", b.State, err)
		}
		n += len(b.Lines)
	}
	if n != 4*MaxBatchRecords {
		t.Fatal(n)
	}
	l = logtest.NewLog(9)
	l.Open(slicesOfEvents(1, MaxRecordBytes)...)
	checkLog(t, l, BatchCorrupt)
}

func FuzzBatchReader(f *testing.F) {
	l := logtest.NewLog(10)
	l.Batch(logtest.Admitted("id"))
	f.Add(l.Content())
	f.Add([]byte("{}\n{"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := NewBatchReader(bytes.NewReader(data), "log", Link{}, NewExclusions(""))
		var end int64
		for {
			b, err := r.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil || b.Start != end || b.End <= end || b.End > int64(len(data)) || b.State == BatchWhole && b.Trailer == nil {
				t.Fatalf("invalid batch after %d: %v %v", end, b, err)
			}
			end = b.End
		}
		if end != int64(len(data)) {
			t.Fatalf("stopped at %d of %d", end, len(data))
		}
	})
}

func BenchmarkBatchReader(b *testing.B) {
	const size = 64 << 20
	l := logtest.NewLog(9)
	events := slicesOfEvents(BatchSize, 180)
	for l.Size() < size {
		l.Batch(events...)
	}
	data := l.Content()[:size]
	for _, name := range []string{"reader", "startup", "sha256"} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(size)
			b.ReportAllocs()
			for b.Loop() {
				switch name {
				case "reader":
					r := NewBatchReader(bytes.NewReader(data), "log", Link{}, NewExclusions(""))
					for {
						batch, err := r.Next()
						if errors.Is(err, io.EOF) {
							break
						}
						if err != nil || batch.State != BatchWhole && batch.State != BatchIncomplete {
							b.Fatal(err, batch.State)
						}
					}
				case "startup":
					if _, _, _, err := unfinished(bytes.NewReader(data), "log", size, time.Minute, nil); err != nil {
						b.Fatal(err)
					}
				case "sha256":
					sha256.Sum256(data)
				}
			}
		})
	}
}
