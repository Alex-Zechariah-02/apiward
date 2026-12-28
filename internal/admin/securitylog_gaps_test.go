// Security log answers that are not complete although their page names no
// missing file: an archive folder away, and a gap that an earlier page found.

package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// The oldest file names no earlier one, so only the listing shows that the archive
// folder was not read.
func TestSecurityLogUnlistedArchiveIsIncomplete(t *testing.T) {
	t.Parallel()
	replace := func(archive string) error { return os.WriteFile(archive, nil, 0o600) }
	for name, spoil := range map[string]func(archive string) error{"listed": nil, "unlisted": replace, "missing": func(string) error { return nil },
		"empty mount point": func(archive string) error { return os.Mkdir(archive, 0o700) }} {
		readable := spoil == nil
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			active, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			if err := os.WriteFile(active, []byte(`{"event_id":"rotation","kind":"audit.rotated","file":"audit.log.1"}`+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			log := audit.OpenAudit(active, audit.Settings{MaxBytes: audit.DefaultAuditBytes, MaxFiles: 64, Append: true, Storage: audit.Storage{Archive: archive}})
			if err := errors.Join(log.OpenErr(), log.Close(t.Context())); err != nil {
				t.Fatal(err)
			}
			if !readable {
				if err := errors.Join(os.RemoveAll(archive), spoil(archive)); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(active+".1", []byte(`{"event_id":"oldest","kind":"admin.read"}`+"\n"), 0o600); err != nil {
				t.Fatal(err)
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

// The last page of a search is not complete when an earlier one found a file
// missing.
func TestSecurityLogEarlierGapIsIncomplete(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	active := s.audit.Path()
	record := `{"event_id":"e1","time":"2026-12-03T08:00:00Z","kind":"request.forwarded","request_id":"000000000000000000000000000000cd","decision":"forwarded","method":"GET","path":"/a/x"}` + "\n"
	for name, content := range map[string]string{
		active:        `{"event_id":"rotation","kind":"audit.rotated","file":"audit.log.2"}` + "\n",
		active + ".1": record + record,
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	page := func(query string) (next string, complete bool) {
		t.Helper()
		var body struct {
			Next     string `json:"next"`
			Complete bool   `json:"complete"`
		}
		reply := listed(s.handleSecurityLog, "/admin/security-log?limit=1"+query)
		if err := json.Unmarshal(reply.Body.Bytes(), &body); err != nil || reply.Code != http.StatusOK {
			t.Fatalf("status %d: %s (%v)", reply.Code, reply.Body, err)
		}
		return body.Next, body.Complete
	}
	next, complete := "", false
	pages := 0
	for more := true; more && pages < 5; pages++ {
		query := ""
		if next != "" {
			query = "&after=" + next
		}
		next, complete = page(query)
		more = next != ""
	}
	if pages != 3 || complete {
		t.Errorf("%d pages, the last one complete %t; want 3 and false", pages, complete)
	}
}
