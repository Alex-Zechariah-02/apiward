// An admitted request that ends with a refusal: its record is the outcome of the
// admission, so losing it keeps the log from a clean end.

package pipeline

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// goneOnce is the context of a client that leaves as soon as left reports so.
type goneOnce struct {
	context.Context
	left func() bool
}

func (c goneOnce) Err() error {
	if c.left() {
		return context.Canceled
	}
	return nil
}

func TestLostRefusalOfAnAdmittedRequestIsNamed(t *testing.T) {
	t.Parallel()
	h, log, path := setup{ops: []policy.Operation{public("GET", "/a/x")}}.open(t)
	left := func() bool {
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(data, []byte(audit.RequestAdmitted)) {
			return false
		}
		log.Fail(errors.New("test: failed")) // the refusal finds no log to go to
		return true
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(goneOnce{t.Context(), left}, http.MethodGet, "/a/x", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("answered %d", rec.Code)
	}
	var incomplete *audit.Incomplete
	if err := log.Close(t.Context()); !errors.As(err, &incomplete) || incomplete.Refused[audit.RequestRejected] != 1 {
		t.Errorf("close: %v, want the lost refusal named", err)
	}
}
