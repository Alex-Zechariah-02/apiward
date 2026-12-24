// Tests for the test harness's readers: audit files up to their logical end
// and the receipts an upstream receiver records.

package gatewaytest

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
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

// A log torn in its first record is repaired by the next start, whose repair
// record leaves offset 0 out.
func TestParseAuditReadsRepairAtStart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(`{"kind":"request.adm`), 0o600); err != nil {
		t.Fatal(err)
	}
	log := audit.OpenAudit(path, audit.Settings{MaxBytes: 1 << 20, MaxFiles: 4, Append: true})
	if err := log.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAudit(data, "audit.log"); err != nil {
		t.Errorf("a repaired log: %v", err)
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

// The log's bookkeeping records are left out; the recovery record is kept.
func TestParseAuditDropsBookkeeping(t *testing.T) {
	t.Parallel()
	var data []byte
	for _, kind := range []string{audit.KindChain, audit.RequestAdmitted, audit.KindCheckpoint, audit.KindRecovered, audit.KindClosed} {
		data = fmt.Appendf(data, "{\"kind\":%q}\n", kind)
	}
	events, err := ParseAudit(data, "audit.log")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || CountKind(events, audit.RequestAdmitted) != 1 || CountKind(events, audit.KindRecovered) != 1 {
		t.Fatalf("events %v, want one %s and one %s", events, audit.RequestAdmitted, audit.KindRecovered)
	}
}

// The rotated files come from the archive folder of the deployment's own
// configuration file, whatever its name, or else from the default one.
func TestRotatedAuditReadsTheConfiguredArchive(t *testing.T) {
	t.Parallel()
	for _, configured := range []bool{false, true} {
		dir := t.TempDir()
		e := &Env{T: t, AuditLog: filepath.Join(dir, "audit.log"), Config: filepath.Join(dir, "deployment.json")}
		archive, settings := audit.DefaultArchive(e.AuditLog), map[string]any{}
		if configured {
			archive = filepath.Join(dir, "elsewhere")
			settings["audit_archive"] = archive
		}
		if err := os.Mkdir(archive, 0o700); err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(archive, filepath.Base(securitylog.RotatedName(e.AuditLog, time.Now())))
		for path, content := range map[string][]byte{want: []byte("{}\n"), e.Config: MustJSON(map[string]any{"gateway": settings})} {
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := e.RotatedAudit(); !slices.Equal(got, []string{want}) {
			t.Errorf("archive configured %v: rotated files %v, want %s", configured, got, want)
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
