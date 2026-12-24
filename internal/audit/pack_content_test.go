// Packing a zero-filled rotated file stops at its records, and reading a
// compressed file's description refuses an incomplete gzip header.

package audit

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestPackEndsAtContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit-2026-11-20T01-00-00.000.log")
	records := []byte(`{"time":"2026-11-20T01:00:00Z","kind":"request.forwarded"}` + "\n" + `{"time":"2026-11-20T01:00:01Z","kind":"request.forwarded"}` + "\n")
	data := append(bytes.Clone(records), make([]byte, 4096)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := pack(t.Context(), path, dir, unboundedArchive)
	if err != nil {
		t.Fatal(err)
	}
	if e.Bytes != int64(len(records)) {
		t.Fatalf("packed description holds %d bytes, want %d", e.Bytes, len(records))
	}
	packed, err := OpenRecords(path + securitylog.PackedSuffix)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(packed)
	if err != nil {
		t.Fatal(err)
	}
	if err := packed.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, records) {
		t.Fatalf("packed content is %d bytes, want the %d record bytes", len(got), len(records))
	}
}

func TestDescribeEndsAtContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit-2026-11-20T01-00-00.000.log")
	records := []byte(`{"time":"2026-11-20T01:00:00Z","kind":"request.forwarded"}` + "\n" + `{"time":"2026-11-20T01:00:01Z","kind":"request.forwarded"}` + "\n")
	data := append(bytes.Clone(records), make([]byte, 4096)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := describe(t.Context(), path, KindArchived)
	if err != nil {
		t.Fatal(err)
	}
	if e.Bytes != int64(len(records)) {
		t.Fatalf("description holds %d bytes, want %d", e.Bytes, len(records))
	}
}

func TestReadPackedRefusesMissingFields(t *testing.T) {
	dir := t.TempDir()
	first := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	e := Event{First: first, Last: first.Add(time.Second), Digest: strings.Repeat("0", 64), Bytes: 1}
	for _, missing := range []string{"first", "last", "bytes", "sha256"} {
		fields := strings.Fields(securitylog.Header{First: e.First, Last: e.Last, Digest: e.Digest, Bytes: e.Bytes}.Comment())
		kept := make([]string, 0, len(fields)-1)
		for _, field := range fields {
			if !strings.HasPrefix(field, missing+"=") {
				kept = append(kept, field)
			}
		}
		if len(kept) != len(fields)-1 {
			t.Fatalf("%s: built %q, want one field removed", missing, strings.Join(kept, " "))
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Comment = strings.Join(kept, " ")
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "audit-"+missing+".log"+securitylog.PackedSuffix)
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		var fieldErr securitylog.FieldError
		if _, err := ReadPacked(path); !errors.As(err, &fieldErr) || fieldErr.Field != missing {
			t.Errorf("%s missing: ReadPacked gave %v", missing, err)
		}
	}
}
