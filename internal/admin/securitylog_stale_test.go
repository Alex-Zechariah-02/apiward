// A security log search whose files change under it and cannot be read again.

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
)

// actingContext runs act at the scan's first look at the context.
type actingContext struct {
	context.Context
	once sync.Once
	act  func()
}

func (c *actingContext) Err() error {
	c.once.Do(c.act)
	return c.Context.Err()
}

func TestSecurityLogKeepsRequestsWhenFilesUnreadable(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	path := s.audit.Path()
	record := `{"event_id":"e1","time":"2026-12-03T08:00:00Z","kind":"request.forwarded","request_id":"000000000000000000000000000000cd","decision":"forwarded","method":"GET","path":"/a/x"}` + "\n"
	// Only the oldest file may be damaged without failing a listing.
	for _, suffix := range []string{".1", ".2"} {
		if err := os.WriteFile(path+suffix, []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := &actingContext{Context: t.Context(), act: func() {
		if err := errors.Join(os.Rename(path+".2", path+"-moved"), os.WriteFile(path+".3.gz", []byte("not gzip"), 0o600)); err != nil {
			t.Error(err)
		}
	}}
	reply := httptest.NewRecorder()
	s.handleSecurityLog(reply, httptest.NewRequestWithContext(ctx, http.MethodGet, "/admin/security-log?limit=1", nil), caller{})
	var body struct {
		Complete bool `json:"complete"`
	}
	if err := json.Unmarshal(reply.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if items, next := pageOf(t, reply); items != 1 || next == "" || body.Complete {
		t.Fatalf("answer %s; want the request found, a cursor and not complete", reply.Body)
	}
	if count := failures(t, c, "log"); count != "1" {
		t.Errorf("%s log failures counted, want 1", count)
	}
}
