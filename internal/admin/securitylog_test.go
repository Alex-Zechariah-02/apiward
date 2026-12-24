// Security log export.

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// Client-chosen values cannot run as spreadsheet formulas in an export, and
// the last columns report truncation, check results and the policy.
func TestSecurityLogCSV(t *testing.T) {
	subject := "=HYPERLINK(1)"
	checks := monitor.CheckResults{
		Ingress: "PASS", Route: "REJECT", Access: "FAIL", Token: "NE", Blocked: "NA",
		Role: "PASS", Rate: "REJECT", Validation: "FAIL", Record: "NE",
	}
	version := int64(4)
	w := httptest.NewRecorder()
	writeLogCSV(w, monitor.Result{Items: []monitor.RequestView{
		{RequestID: "r", Method: "-2+3", Path: "+1", Subject: &subject, Roles: []string{"-A"}, Truncated: true},
		{RequestID: "r2", Checks: &checks, Version: &version, TemporaryRules: []int64{2, 5}},
	}, Searched: []string{"audit.log"}}, nil, []string{}, true)
	body := w.Body.String()
	if !strings.Contains(body, "'-2+3") || !strings.Contains(body, "'+1") || !strings.Contains(body, "'=HYPERLINK(1)") || !strings.Contains(body, "'-A") || w.Header().Get("X-Security-Log-Complete") != "true" {
		t.Errorf("csv: %s %v", body, w.Header())
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if !strings.HasSuffix(lines[0], ",path_truncated,checks,version,temporary_rules") || !strings.HasSuffix(lines[1], ",true,,,") {
		t.Errorf("csv last columns: %s", body)
	}
	if !strings.HasSuffix(lines[2], ",PASS REJECT FAIL NE NA PASS REJECT FAIL NE,4,2 5") {
		t.Errorf("csv checks, version, temporary_rules: %s", body)
	}
}

func TestSecurityLogCSVMissingFile(t *testing.T) {
	missing := []string{"audit.log.2"}
	w := httptest.NewRecorder()
	writeLogCSV(w, monitor.Result{Missing: missing}, nil, missing, false)
	if got := w.Header().Get("X-Security-Log-Complete"); got != "false" {
		t.Errorf("complete header: %q", got)
	}
	if got := w.Header().Get("X-Security-Log-Files-Missing"); got != "audit.log.2" {
		t.Errorf("files missing header: %q", got)
	}
}

// A query that does not parse is refused, not answered with unfiltered rows.
func TestSecurityLogMalformedQuery(t *testing.T) {
	s := testServer(openController(t))
	w := httptest.NewRecorder()
	s.handleSecurityLog(w, httptest.NewRequest(http.MethodGet, "/admin/security-log?ref=%zz&decision=refused", nil), caller{})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"field":"query"`) {
		t.Fatalf("malformed query: %d %s", w.Code, w.Body)
	}
}

// Security log scans run one at a time; a second is refused at once with
// 503 busy and Retry-After instead of waiting.
func TestLogScansQueue(t *testing.T) {
	s := testServer(openController(t))
	scan := func(w http.ResponseWriter) bool {
		return s.scanLog(w, httptest.NewRequest(http.MethodGet, "/admin/security-log", nil), caller{})
	}
	if !scan(httptest.NewRecorder()) {
		t.Fatal("the first scan did not start")
	}
	second := httptest.NewRecorder()
	if scan(second) {
		t.Fatal("a second scan ran beside the first")
	}
	if second.Code != http.StatusServiceUnavailable || second.Header().Get("Retry-After") != "1" || !strings.Contains(second.Body.String(), "busy") {
		t.Fatalf("second scan answered %d %v %s", second.Code, second.Header(), second.Body)
	}
	s.scanDone()
	if !scan(httptest.NewRecorder()) {
		t.Fatal("no scan started after the first ended")
	}
}

// A scan refused for want of its slot is counted as busy, as a sign-in
// refused for want of a hashing slot is.
func TestBusyLogScanIsCounted(t *testing.T) {
	c := openController(t)
	s := testServer(c)
	s.scans <- struct{}{}
	reply := listed(s.handleSecurityLog, "/admin/security-log")
	if reply.Code != http.StatusServiceUnavailable || reply.Header().Get("Retry-After") != "1" || !strings.Contains(reply.Body.String(), "busy") {
		t.Fatalf("scan without a slot: %d %v %s", reply.Code, reply.Header(), reply.Body)
	}
	if got := failures(t, c, "busy"); got != "1" {
		t.Fatalf("busy failures counted: %s", got)
	}
}

// A log that cannot be read is counted even when the client left meanwhile.
func TestSecurityLogFailureCountsAfterClientLeft(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	active := s.audit.Path()
	if err := os.Remove(active); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(active, 0o700); err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	s.handleSecurityLog(httptest.NewRecorder(), httptest.NewRequestWithContext(gone, http.MethodGet, "/admin/security-log", nil), caller{})
	if got := failures(t, c, "log"); got != "1" {
		t.Fatalf("log failures counted: %s", got)
	}
}

func TestSecurityLogMissingPredecessorIsIncomplete(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	active := s.audit.Path()
	missing := "audit.log.2"
	for name, content := range map[string]string{
		active:        `{"event_id":"rotation","kind":"audit.rotated","file":"audit.log.2"}` + "\n",
		active + ".1": `{"event_id":"oldest","kind":"admin.read"}` + "\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, format := range []string{"", "json", "csv"} {
		t.Run(format, func(t *testing.T) {
			reply := listed(s.handleSecurityLog, "/admin/security-log?format="+format)
			if reply.Code != http.StatusOK {
				t.Fatalf("status %d: %s", reply.Code, reply.Body)
			}
			if format == "csv" {
				if got := reply.Header().Get("X-Security-Log-Complete"); got != "false" {
					t.Errorf("complete header = %q; want false", got)
				}
				if got := reply.Header().Get("X-Security-Log-Files-Missing"); got != missing {
					t.Errorf("missing header = %q; want %q", got, missing)
				}
				return
			}
			var body struct {
				Complete bool     `json:"complete"`
				Missing  []string `json:"files_missing"`
			}
			if err := json.Unmarshal(reply.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Complete || !slices.Equal(body.Missing, []string{missing}) {
				t.Errorf("coverage = %+v; want incomplete with %q", body, missing)
			}
		})
	}
}

// A file gone when the scan opens it is reported missing, not a scan error.
func TestSecurityLogScanMissingFileIsIncomplete(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.audit.Path()); err != nil {
		t.Fatal(err)
	}
	reply := listed(s.handleSecurityLog, "/admin/security-log?format=json")
	if reply.Code != http.StatusOK {
		t.Fatalf("status %d: %s", reply.Code, reply.Body)
	}
	var body struct {
		Complete bool     `json:"complete"`
		Missing  []string `json:"files_missing"`
	}
	if err := json.Unmarshal(reply.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if missing := "audit.log"; body.Complete || !slices.Equal(body.Missing, []string{missing}) {
		t.Errorf("coverage = %+v; want incomplete with %q", body, missing)
	}
}

func TestSecurityLogUnknownExports(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	ref := "000000000000000000000000000000cd"
	content := `{"event_id":"e1","time":"2026-12-03T08:00:00Z","kind":"request.admitted","request_id":"` + ref + `","stage":"AUDIT","decision":"admit","method":"GET","path":"/a/x","operation":"read-a","api":"a","subject":"bob","client_address":"127.0.0.1"}` + "\n" +
		`{"event_id":"e2","time":"2026-12-03T08:00:01Z","kind":"request.outcome_unknown","request_id":"` + ref + `","decision":"unknown","method":"GET","path":"/a/x","operation":"read-a","api":"a","subject":"bob","client_address":"127.0.0.1","reason":"unclean_stop"}` + "\n"
	if err := os.WriteFile(s.audit.Path(), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	jsonReply := listed(s.handleSecurityLog, "/admin/security-log?decision=unknown&format=json")
	if jsonReply.Code != http.StatusOK {
		t.Fatalf("json export: %d %s", jsonReply.Code, jsonReply.Body)
	}
	var page struct {
		Items []monitor.RequestView `json:"items"`
	}
	if err := json.Unmarshal(jsonReply.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].RequestID != ref || page.Items[0].Decision != "unknown" {
		t.Fatalf("json export items = %+v, want one unknown row for %s", page.Items, ref)
	}

	csvReply := listed(s.handleSecurityLog, "/admin/security-log?decision=unknown&format=csv")
	if csvReply.Code != http.StatusOK || !strings.Contains(csvReply.Body.String(), ref+",unknown,") {
		t.Fatalf("csv export: %d %s", csvReply.Code, csvReply.Body)
	}

	refusedReply := listed(s.handleSecurityLog, "/admin/security-log?decision=refused")
	if refusedReply.Code != http.StatusOK || strings.Contains(refusedReply.Body.String(), ref) {
		t.Fatalf("refused filter included unknown row: %d %s", refusedReply.Code, refusedReply.Body)
	}
}

// A damaged first record names no earlier file, so only the listing shows
// that the archive folder was not read.
func TestSecurityLogUnlistedArchiveIsIncomplete(t *testing.T) {
	t.Parallel()
	for name, readable := range map[string]bool{"listed": true, "unlisted": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			log := audit.OpenAudit(active, audit.Settings{Storage: audit.Storage{Archive: archive}})
			if err := errors.Join(log.OpenErr(), log.Close(t.Context())); err != nil {
				t.Fatal(err)
			}
			if !readable {
				if err := errors.Join(os.Remove(archive), os.WriteFile(archive, nil, 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			for path, content := range map[string]string{
				active:        `{"event_id":"rotation","kind":"audit.rotated","file":"audit.log.1"}` + "\n",
				active + ".1": "damaged\n",
			} {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s := testServer(openController(t))
			s.audit = log
			for _, format := range []string{"", "json", "csv"} {
				reply := listed(s.handleSecurityLog, "/admin/security-log?format="+format)
				if reply.Code != http.StatusOK {
					t.Fatalf("format %q: status %d: %s", format, reply.Code, reply.Body)
				}
				if format == "csv" {
					header := reply.Header()
					if got := header.Get("X-Security-Log-Complete"); got != strconv.FormatBool(readable) || header.Get("X-Security-Log-Files-Missing") != "" {
						t.Errorf("csv coverage = %v; want complete %t and no missing file", header, readable)
					}
					continue
				}
				var body struct {
					Complete bool     `json:"complete"`
					Missing  []string `json:"files_missing"`
				}
				if err := json.Unmarshal(reply.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body.Complete != readable || len(body.Missing) != 0 {
					t.Errorf("format %q: coverage = %+v; want complete %t and no missing file", format, body, readable)
				}
			}
		})
	}
}
