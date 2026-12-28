// Boundary cases where a valid digest alone is insufficient.
package audit

import (
	"bytes"
	"strings"
	"testing"

	logtest "github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func TestReaderContinuity(t *testing.T) {
	for _, schema := range []int{9, 10} {
		l := logtest.NewLog(schema)
		l.Batch(logtest.Admitted("a"))
		l.Batch(logtest.Closed())
		file := l.Rotate()
		l.Signed = true
		l.Batch(logtest.Forwarded("a"))
		end := bytes.LastIndexByte(file.Content[:len(file.Content)-1], '\n') + 1
		link := compareReaders(t, file.Content[:end], file.Name, Link{}, NewExclusions(""), BatchWhole, BatchIncomplete)
		b, err := NewBatchReader(bytes.NewReader(l.Content()), "log", link, NewExclusions("")).Next()
		if err != nil || !b.Broken || b.Anchor != AnchorNone {
			t.Fatalf("continuation after missing trailer: %+v %v", b, err)
		}
	}
	l := logtest.NewLog(10)
	l.Batch(slicesOfEvents(BatchSize+1, 1)...)
	checkLog(t, l, BatchCorrupt)
	l = logtest.NewLog(10)
	l.Batch(logtest.Closed())
	data := l.Content()
	at := bytes.IndexByte(data, '\n') + 1
	bad := bytes.Replace(data[at:], []byte(strings.Repeat("0", 31)+"1"), []byte(strings.Repeat("0", 31)+"2"), 1)
	compareReaders(t, append(data[:at:at], bad...), "log", Link{}, NewExclusions(""), BatchCorrupt)
}

func TestReaderBrokenRecovery(t *testing.T) {
	l := logtest.NewLog(9)
	l.Batch(logtest.Closed())
	file := l.Rotate()
	l.Run(9)
	l.Batch(logtest.Event{Kind: KindLoss, Members: `"count":1`})
	l.Batch(logtest.Replaced(reasonSync, file.Name, 0))
	// Invalidate the digest without changing the startup kind or the recorded head.
	data := bytes.Replace(l.Content(), []byte(`"count":1`), []byte(`"count":2`), 1)
	x := NewExclusions(logtest.Active)
	if _, err := x.Startup(bytes.NewReader(data), logtest.Active); err != nil {
		t.Fatal(err)
	}
	compareReaders(t, file.Content, file.Name, Link{}, x, BatchWhole)
}

func TestReaderVersionOnly(t *testing.T) {
	for _, padding := range []int{0, 4096, 64000} {
		data := []byte("{\"schema\":10,\"extra\":\"" + strings.Repeat("x", padding) + "\"}\n")
		file := &countedLog{Reader: bytes.NewReader(data)}
		got, err := lastSchema(file)
		if err != nil || got != 10 {
			t.Fatalf("version %d %v", got, err)
		}
	}
}

func TestWindowStartupLimit(t *testing.T) {
	l := logtest.NewLog(9)
	first := l.Batch(slicesOfEvents(128, 64000)...)
	l.Run(9)
	for range 3 {
		events := slicesOfEvents(64, 64000)
		for i := range events {
			events[i].Kind = RequestUnknown
		}
		l.Batch(events...)
	}
	l.Batch(logtest.Torn(logtest.Active, 0))
	w := NewBatchWindows(bytes.NewReader(l.Content()), logtest.Active, l.Size(), Link{}, NewExclusions(logtest.Active))
	win, err := w.Read(first.End, 4<<20, 16<<20)
	if err != nil || !win.Short || win.Next != 0 || len(win.Batches) != 0 || win.Bytes > 16<<20 {
		t.Fatalf("startup beyond page: %+v, %v", win, err)
	}
}
