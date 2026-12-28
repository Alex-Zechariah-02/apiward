// Forward and backward readers must agree on local evidence.
package audit

import (
	"bytes"
	"errors"
	"io"
	"math"
	"slices"
	"strings"
	"testing"

	logtest "github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

type verdict struct {
	start, end  int64
	state       BatchState
	anchor      Anchor
	run, reason string
}

func describeBatch(b *Batch) verdict {
	return verdict{b.Start, b.End, b.State, b.Anchor, b.Run, b.Reason}
}

func compareReaders(t *testing.T, data []byte, name string, before Link, x *Exclusions, states ...BatchState) Link {
	t.Helper()
	var want []verdict
	r := NewBatchReader(bytes.NewReader(data), name, before, x)
	var end int64
	for {
		b, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if b.Start != end || b.End <= end || b.End > int64(len(data)) {
			t.Fatalf("range after %d: %+v", end, describeBatch(b))
		}
		for _, l := range b.Lines {
			if !bytes.Equal(l.Text, data[l.Start:l.End-1]) {
				t.Fatalf("wrong bytes at %d", l.Start)
			}
		}
		end = b.End
		want = append(want, describeBatch(b))
	}
	if end != int64(len(data)) {
		t.Fatalf("ended at %d of %d", end, len(data))
	}
	if states != nil {
		var got []BatchState
		for _, b := range want {
			got = append(got, b.state)
		}
		if !slices.Equal(got, states) {
			t.Errorf("got %+v, want %v", want, states)
		}
	}
	for _, size := range []int64{1, 547, 4096} {
		w := NewBatchWindows(bytes.NewReader(data), name, end, before, x)
		var got []verdict
		for cursor := end; cursor > 0; {
			win, err := w.Read(cursor, size, math.MaxInt64)
			if err != nil || win.Next >= cursor || win.Short {
				t.Fatalf("window %d at %d: %+v %v", size, cursor, win, err)
			}
			for _, b := range slices.Backward(win.Batches) {
				got = append(got, describeBatch(b))
			}
			cursor = win.Next
		}
		slices.Reverse(got)
		if !slices.Equal(got, want) {
			t.Fatalf("window %d: %v, forward %v", size, got, want)
		}
	}
	return r.Link()
}

func checkLog(t *testing.T, l *logtest.Log, want ...BatchState) {
	t.Helper()
	compareReaders(t, l.Content(), logtest.Active, Link{}, NewExclusions(logtest.Active), want...)
}

func TestBatchShapes(t *testing.T) {
	for _, schema := range []int{8, 9, 10} {
		l := logtest.NewLog(schema)
		l.Batch(logtest.Admitted("a"))
		l.Open(logtest.Closed())
		tail := BatchIncomplete
		if schema == 8 {
			tail = BatchLegacy
		}
		checkLog(t, l, BatchWhole, tail)
		l.Run(10)
		l.Batch(logtest.Closed())
		checkLog(t, l, BatchWhole, tail, BatchWhole)
	}
	future := logtest.NewLog(11)
	future.Open(logtest.Closed())
	checkLog(t, future, BatchUnsupported)
	for name, events := range map[string][]logtest.Event{
		"missing":      {logtest.Part("a", 1, 2)},
		"duplicate":    {logtest.Part("a", 1, 2), logtest.Part("a", 1, 2)},
		"identity":     {logtest.Part("a", 1, 2), logtest.Part("b", 2, 2)},
		"repeat group": {logtest.Part("a", 1, 1), logtest.Part("a", 1, 1)},
		"gap":          {logtest.Part("a", 1, 2), logtest.Closed(), logtest.Part("a", 2, 2)},
		"valid":        {logtest.Part("a", 1, 2), logtest.Part("a", 2, 2)},
	} {
		t.Run(name, func(t *testing.T) {
			l := logtest.NewLog(10)
			l.Batch(events...)
			state := BatchCorrupt
			if name == "valid" {
				state = BatchWhole
			}
			checkLog(t, l, state)
		})
	}
}

func TestTrailerFields(t *testing.T) {
	l := logtest.NewLog(10)
	l.Batch(logtest.Admitted("a"))
	data := l.Content()
	at := bytes.IndexByte(data, '\n') + 1
	for _, key := range []string{"schema", "run", "event_id", "time", "seq", "kind", "batch", "records", "first_seq", "offset", "previous_sha256", "sha256"} {
		t.Run(key, func(t *testing.T) {
			s := string(data[at:])
			start := strings.Index(s, `"`+key+`":`) + len(key) + 3
			end := strings.IndexAny(s[start:], ",}") + start
			bad := append(bytes.Clone(data[:at]), s[:start]+"null"+s[end:]...)
			compareReaders(t, bad, logtest.Active, Link{}, NewExclusions(""), BatchCorrupt)
		})
	}
}

func TestRunBreak(t *testing.T) {
	l := logtest.NewLog(10)
	l.Batch(logtest.Admitted("a"))
	middle := l.Batch(logtest.Forwarded("a"))
	l.Batch(logtest.Committed("id"), logtest.Closed())
	l.Run(9)
	l.Batch(logtest.Closed())
	data := l.Content()
	removed := slices.Delete(bytes.Clone(data), int(middle.Start), int(middle.End))
	compareReaders(t, removed, "log", Link{}, NewExclusions(""), BatchWhole, BatchCorrupt, BatchWhole)
	bad := bytes.Replace(data, []byte("forwarded"), []byte("forwarDed"), 1)
	compareReaders(t, bad, "log", Link{}, NewExclusions(""), BatchWhole, BatchCorrupt, BatchWhole, BatchWhole)
	r := NewBatchReader(bytes.NewReader(bad), "log", Link{}, NewExclusions(""))
	for i, want := range []bool{false, false, true, false} {
		b, err := r.Next()
		if err != nil || b.Broken != want {
			t.Fatalf("batch %d broken want %v: %v %v", i, want, b, err)
		}
	}
	bad = bytes.Replace(data, []byte(`"schema":10`), []byte(`"schema": 9`), 1)
	compareReaders(t, bad, "log", Link{}, NewExclusions(""), BatchCorrupt, BatchWhole, BatchWhole, BatchWhole)
}

func TestFileLinks(t *testing.T) {
	for _, schema := range []int{9, 10} {
		for _, signed := range []bool{false, true} {
			l := logtest.NewLog(schema)
			l.Signed = signed
			l.Batch(logtest.Admitted("a"))
			f := l.Rotate()
			l.Batch(logtest.Forwarded("a"))
			x := NewExclusions("")
			before := compareReaders(t, f.Content, f.Name, Link{}, x, BatchWhole)
			w := NewBatchWindows(bytes.NewReader(f.Content), f.Name, int64(len(f.Content)), Link{}, x)
			got, _, err := w.Link()
			if err != nil || got != before {
				t.Fatal("wrong tail link", got, err)
			}
			compareReaders(t, l.Content(), "log", before, x, BatchWhole)
			b, err := NewBatchReader(bytes.NewReader(l.Content()), "log", Link{}, x).Next()
			want := AnchorNone
			if signed {
				want = AnchorCheckpoint
			}
			if err != nil || b.Anchor != want || b.State != BatchWhole {
				t.Fatalf("suffix: %v %v", b, err)
			}
			bad := bytes.Replace(l.Content(), []byte("forwarded"), []byte("forwarDed"), 1)
			compareReaders(t, bad, "log", before, x, BatchCorrupt)
			if signed {
				compareReaders(t, bad, "log", Link{}, x, BatchCorrupt)
			}
		}
	}
}

func TestEveryCut(t *testing.T) {
	for _, schema := range []int{9, 10} {
		l := logtest.NewLog(schema)
		first := l.Batch(logtest.Admitted("a"))
		l.Batch(logtest.Closed())
		data := l.Content()
		for cut := 0; cut <= len(data); cut++ {
			r := NewBatchReader(bytes.NewReader(data[:cut]), "log", Link{}, NewExclusions(""))
			var end int64
			var kinds []string
			for {
				b, err := r.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil || b.Start != end {
					t.Fatalf("cut %d at %d: %v", cut, end, err)
				}
				end = b.End
				if b.State == BatchWhole {
					kinds = append(kinds, b.Lines[0].Kind)
				} else if b.State != BatchIncomplete {
					t.Fatalf("cut %d: %+v", cut, describeBatch(b))
				}
			}
			var want []string
			if int64(cut) >= first.End {
				want = append(want, RequestAdmitted)
			}
			if cut == len(data) {
				want = append(want, KindClosed)
			}
			if end != int64(cut) || !slices.Equal(kinds, want) {
				t.Fatalf("cut %d through %d: %v want %v", cut, end, kinds, want)
			}
		}
	}
}
