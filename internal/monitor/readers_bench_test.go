// What each reader of the security log costs over a log of 64 MiB: a start, the
// newest page, a page far back, an export and a verification.

package monitor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

const benchBytes = 64 << 20

// batchedLog writes a log of one file and one run, benchBytes long, that ends without
// a stop. Each batch admits 32 requests and forwards them, 10 ms apart. It holds one
// batch in memory, so that the peak heap of a run is that of the reader.
func batchedLog(b *testing.B) (path string) {
	b.Helper()
	const requests = 32
	path = filepath.Join(b.TempDir(), "audit.log")
	file, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	var batch bytes.Buffer
	var head [sha256.Size]byte
	seq, at := 0, time.Now().Add(-time.Hour).UTC()
	line := func(kind, members string) {
		seq++
		fmt.Fprintf(&batch, `{"schema":9,"event_id":"0123456789abcdef-%d","time":"%s","seq":%d,"kind":"%s",%s}`+"\n", seq, at.Format(time.RFC3339Nano), seq, kind, members)
	}
	for id, size := 0, 0; size < benchBytes; id += requests {
		batch.Reset()
		for n := range 2 * requests {
			at = at.Add(5 * time.Millisecond)
			request := id + n%requests
			members := fmt.Sprintf(`"request_id":"%032x","method":"GET","path":"/orders/%d","operation":"orders.read","api":"orders","subject":"user-%d","roles":["reader","support"],"client_address":"192.0.2.10","generation":"g-1"`, request, request, request%50)
			if n < requests {
				line("request.admitted", members+`,"decision":"allow","stage":"AUDIT"`)
			} else {
				line("request.forwarded", members+`,"decision":"forwarded","stage":"FORWARD","status":200,"duration_ms":1.5,"upstream_ms":0.8`)
			}
		}
		sum := sha256.New()
		sum.Write(head[:])
		sum.Write(batch.Bytes())
		sum.Sum(head[:0])
		line("audit.chain", fmt.Sprintf(`"sha256":"%x"`, head))
		n, err := file.Write(batch.Bytes())
		if err != nil {
			b.Fatal(err)
		}
		size += n
	}
	if err := file.Close(); err != nil {
		b.Fatal(err)
	}
	return path
}

// BenchmarkReaderStart opens the log as after a crash. The files cannot count what a
// start or a verification reads: both take the log's whole content.
func BenchmarkReaderStart(b *testing.B) {
	path := batchedLog(b)
	info, err := os.Stat(path)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(info.Size())
	b.ReportAllocs()
	for b.Loop() {
		log := audit.OpenAudit(path, audit.Settings{MaxBytes: 2 * benchBytes, MaxFiles: 64, Append: true, OutcomeWindow: 2 * time.Hour})
		b.StopTimer()
		if err := log.OpenErr(); err != nil {
			b.Fatal(err)
		}
		if err := log.Close(context.Background()); err != nil {
			b.Fatal(err)
		}
		if err := os.Truncate(path, info.Size()); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
}

// benchSearch reads one page from start, and reports the bytes that it takes.
func benchSearch(b *testing.B, path string, start *Cursor, query Query, limit int, scan int64, want int) {
	var used ledger
	w := folderWalk(path, "")
	list := w.snapshot
	snapshot := func(read func(audit.Snapshot) error) error {
		return list(func(s audit.Snapshot) error {
			s.Active = &counted{LogReader: s.Active, ledger: &used}
			return read(s)
		})
	}
	b.ReportAllocs()
	for b.Loop() {
		w := folderWalk(path, "")
		w.snapshot = snapshot
		result, err := w.search(b.Context(), start, query, limit, scan)
		if err != nil || len(result.Items) < want {
			b.Fatalf("%d requests (%v), want %d", len(result.Items), err, want)
		}
	}
	b.ReportMetric(float64(used.bytes)/float64(b.N), "read-B/op")
}

func BenchmarkReaderNewestPage(b *testing.B) {
	benchSearch(b, batchedLog(b), nil, Query{}, 100, PageScan, 100)
}

func BenchmarkReaderFarPage(b *testing.B) {
	path := batchedLog(b)
	head, err := headOf(path)
	if err != nil {
		b.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		b.Fatal(err)
	}
	const from = benchBytes / 8
	line, err := bufio.NewReader(io.NewSectionReader(file, from, audit.MaxRecordBytes)).ReadBytes('\n')
	if err := errors.Join(err, file.Close()); err != nil {
		b.Fatal(err)
	}
	benchSearch(b, path, &Cursor{File: "audit.log", First: head.ID, Offset: from + int64(len(line))}, Query{}, 100, PageScan, 100)
}

// BenchmarkReaderExport exports the requests of one subject in 50.
func BenchmarkReaderExport(b *testing.B) {
	b.SetBytes(benchBytes)
	benchSearch(b, batchedLog(b), nil, Query{Filter: Filter{subject: "user-7"}}, ExportRows, ExportScan, 1000)
}

func BenchmarkReaderVerify(b *testing.B) {
	path := batchedLog(b)
	b.SetBytes(benchBytes)
	b.ReportAllocs()
	for b.Loop() {
		if report, err := audit.VerifyChain([]string{path}, nil); err != nil || !report.Valid() || report.Unchained != 0 {
			b.Fatalf("report %+v (%v), want a valid log", report, err)
		}
	}
}
