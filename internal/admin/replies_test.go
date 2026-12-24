// Admin replies: what a JSON answer commits and carries, and what a client
// that has gone away still leaves on record.

package admin

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// A part of the gateway that fails while the client has already gone is
// still counted; only the client's own cancellation is not.
func TestFailCountsCauseAfterClientLeft(t *testing.T) {
	c := withPassword(t, "a long and unusual test password")
	s := testServer(c)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequest(http.MethodGet, "/admin/status", nil).WithContext(ctx)
	s.fail(httptest.NewRecorder(), r, nil, "unavailable", monitor.FailStore, errors.New("test: the database failed"))
	if got := failures(t, c, monitor.FailStore.String()); got != "1" {
		t.Fatalf("store failures counted: %s, want 1", got)
	}
	s.fail(httptest.NewRecorder(), r, nil, "unavailable", monitor.FailStore, context.Canceled)
	if got := failures(t, c, monitor.FailStore.String()); got != "1" {
		t.Fatalf("store failures counted after the client's own cancellation: %s, want 1", got)
	}
}

// statusWatch records whether a status was written.
type statusWatch struct {
	*httptest.ResponseRecorder
	wrote bool
}

func (s *statusWatch) WriteHeader(status int) {
	s.wrote = true
	s.ResponseRecorder.WriteHeader(status)
}

// A value that cannot be encoded never leaves a success status on the wire.
func TestWriteJSONEncodesBeforeStatus(t *testing.T) {
	w := &statusWatch{ResponseRecorder: httptest.NewRecorder()}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("an unencodable value was answered")
			}
		}()
		WriteJSON(w, http.StatusOK, math.NaN())
	}()
	if w.wrote {
		t.Fatal("a status was committed before the value failed to encode")
	}
}

// cutWriter fails every body write, as a connection the client closed does.
type cutWriter struct{ *httptest.ResponseRecorder }

func (cutWriter) Write([]byte) (int, error) { return 0, errors.New("test: the client left") }

// An answer is JSON that no cache keeps, and one that cannot be written whole
// aborts its connection.
func TestWriteJSONAnswer(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	WriteJSON(rec, http.StatusCreated, map[string]int{"n": 1})
	if rec.Code != http.StatusCreated || rec.Body.String() != "{\"n\":1}\n" || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("answer %d %q %v", rec.Code, rec.Body, rec.Header())
	}
	defer func() {
		if cause := recover(); cause != http.ErrAbortHandler {
			t.Errorf("a failed write ended with %v, want http.ErrAbortHandler", cause)
		}
	}()
	WriteJSON(cutWriter{httptest.NewRecorder()}, http.StatusOK, 1)
}
