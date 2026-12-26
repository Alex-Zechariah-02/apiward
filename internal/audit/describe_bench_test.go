// Benchmarks and edge-case tests for describing rotated security log files
// (64 MiB plain scan and plain eviction description).

package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func writeRotatedFixture(b *testing.B, targetBytes int64) (dir, name string) {
	b.Helper()
	dir = b.TempDir()
	name = "audit-2026-12-27T01-00-00.000.log"
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		b.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	base := time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC)
	var written int64
	for i := 0; written < targetBytes; i++ {
		ts := base.Add(time.Duration(i) * time.Millisecond).Format(time.RFC3339Nano)
		line := fmt.Sprintf(`{"schema":9,"run":"r1","seq":%d,"time":"%s","kind":"request.forwarded","request_id":"req-%08d","method":"GET","path":"/orders/wallet","status":200,"decision":"allowed","subject":"cust-0001"}`+"\n", i+1, ts, i)
		n, err := w.WriteString(line)
		if err != nil {
			b.Fatal(err)
		}
		written += int64(n)
	}
	if err := w.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	return dir, name
}

func BenchmarkDescribe64M(b *testing.B) {
	dir, name := writeRotatedFixture(b, 64<<20)
	path := filepath.Join(dir, name)
	ctx := context.Background()
	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		ev, err := describe(ctx, path, "audit.archived")
		if err != nil {
			b.Fatal(err)
		}
		if ev.Bytes < 64<<20 || ev.First.IsZero() || !ev.Last.After(ev.First) || len(ev.Digest) != 64 {
			b.Fatalf("unexpected description: %+v", ev)
		}
	}
}

func BenchmarkDescribeEvictedPlain(b *testing.B) {
	dir, name := writeRotatedFixture(b, 64<<20)
	root, err := os.OpenRoot(dir)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := root.Close(); err != nil {
			b.Logf("close root: %v", err)
		}
	})
	f := securitylog.File{Dir: dir, Name: name}
	ctx := context.Background()
	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		ev, digest, err := describeEvicted(ctx, root, f)
		if err != nil {
			b.Fatal(err)
		}
		if ev.Bytes < 64<<20 || digest != ev.Digest {
			b.Fatalf("unexpected eviction description: bytes=%d digest=%q ev=%q", ev.Bytes, digest, ev.Digest)
		}
	}
}

func TestDescribeEdgeCases(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	t1 := time.Date(2026, 12, 27, 1, 0, 1, 0, time.UTC)
	t2 := time.Date(2026, 12, 27, 1, 0, 2, 0, time.UTC)

	t.Run("malformed trailing time falls back to last valid time", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(dir, "malformed.log")
		content := fmt.Sprintf(
			"{\"time\":\"bad-time\"}\n{\"time\":\"%s\"}\n{\"time\":\"%s\"}\n{\"time\":\"9999-99-99T99:99:99Z\"}\n",
			t1.Format(time.RFC3339Nano), t2.Format(time.RFC3339Nano),
		)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		ev, err := describe(t.Context(), path, "audit.archived")
		if err != nil {
			t.Fatal(err)
		}
		if !ev.First.Equal(t1) || !ev.Last.Equal(t2) {
			t.Fatalf("first=%v last=%v, want %v and %v", ev.First, ev.Last, t1, t2)
		}
	})

	t.Run("plain file with untrimmed zero tail hashes full stored bytes", func(t *testing.T) {
		t.Parallel()
		name := "untrimmed.log"
		path := filepath.Join(dir, name)
		body := fmt.Sprintf("{\"time\":\"%s\"}\n", t1.Format(time.RFC3339Nano))
		stored := append([]byte(body), make([]byte, 128)...)
		if err := os.WriteFile(path, stored, 0o600); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := root.Close(); err != nil {
				t.Logf("close root: %v", err)
			}
		})
		ev, digest, err := describeEvicted(t.Context(), root, securitylog.File{Dir: dir, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		wantBody := sha256.Sum256([]byte(body))
		wantStored := sha256.Sum256(stored)
		if ev.Digest != hex.EncodeToString(wantBody[:]) {
			t.Fatalf("ev.Digest = %s, want logical digest %x", ev.Digest, wantBody)
		}
		if digest != hex.EncodeToString(wantStored[:]) {
			t.Fatalf("stored digest = %s, want full stored digest %x", digest, wantStored)
		}
	})
}
