// Tests for the test harness's readers: audit files up to their logical end
// and the receipts an upstream receiver records.

package gatewaytest

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestReadLiveAuditSkipsZeroTail(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	line := `{"kind":"request.admitted","request_id":"req-1"}` + "\n"
	buf := make([]byte, 1<<20)
	copy(buf, line)
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readLiveAudit(path)
	if err != nil {
		t.Fatalf("readLiveAudit: %v", err)
	}
	if string(got) != line {
		t.Fatalf("readLiveAudit returned %d bytes (%q), want %q", len(got), got, line)
	}
	events, err := ParseAudit(got, filepath.Base(path))
	if err != nil || len(events) != 1 || events[0]["request_id"] != "req-1" {
		t.Fatalf("ParseAudit: %v %v", events, err)
	}
}

// A torn record is explained only by an audit.recovered offset that is an
// integer naming a record start: a fractional, non-number or out-of-file
// offset fails the parse instead of silently naming another record.
func TestParseAuditChecksRecoveredOffset(t *testing.T) {
	t.Parallel()
	first := `{"kind":"request.admitted","seq":1}` + "\n"
	partial := `{"kind":"request.rejected","request_id":"94d3` + "\n"
	recovered := `{"kind":"audit.recovered","file":"audit.log","offset":` + strconv.Itoa(len(first)) + `}` + "\n"
	if _, err := ParseAudit([]byte(first+partial+recovered), "audit.log"); err != nil {
		t.Fatalf("the torn record's integral offset: %v", err)
	}
	for _, offset := range []string{
		strconv.Itoa(len(first)) + ".5", // int() truncation would name the torn record
		"1e19",
		strconv.Itoa(len(first) + 4096),
		"-1",
		`"abc"`,
	} {
		bad := `{"kind":"audit.recovered","file":"audit.log","offset":` + offset + `}` + "\n"
		if _, err := ParseAudit([]byte(first+partial+bad), "audit.log"); err == nil {
			t.Errorf("offset %s explained the torn record at %d", offset, len(first))
		}
	}
}

// A request body the connection cut short is recorded with its read error,
// so a test never reads the partial body as the whole one.
func TestReceiverRecordsACutBody(t *testing.T) {
	t.Parallel()
	rc := NewReceiver(t, "cut")
	conn, err := net.Dial("tcp", rc.Addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc"); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	WaitFor(t, time.Now().Add(5*time.Second), "the receipt", func() bool { return rc.Count() == 1 })
	got := rc.Receipts()[0]
	if got.BodyErr == nil || got.Body != "abc" {
		t.Fatalf("cut body recorded as %q, %v", got.Body, got.BodyErr)
	}
}
