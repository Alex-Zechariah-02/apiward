// A stale precondition's answer whose policy read fails is a store failure
// (503), never a 412 without the ETag the client needs to retry.

package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
)

func TestStalePreconditionWithFailedReadIsAStoreFailure(t *testing.T) {
	s := testServer(openController(t))
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/admin/policy", nil)
	w := httptest.NewRecorder()
	s.writePolicyOutcome(w, r, caller{}, controller.Outcome{}, http.StatusPreconditionFailed, 0)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
	if etag := w.Header().Get("ETag"); etag != "" {
		t.Fatalf("ETag = %q on a failed read", etag)
	}
}

func TestStalePreconditionCarriesTheConfirmedETag(t *testing.T) {
	s := testServer(openController(t))
	r := httptest.NewRequest(http.MethodPut, "/admin/policy", nil)
	w := httptest.NewRecorder()
	s.writePolicyOutcome(w, r, caller{}, controller.Outcome{}, http.StatusPreconditionFailed, 0)
	if w.Code != http.StatusPreconditionFailed || w.Header().Get("ETag") == "" {
		t.Fatalf("status = %d, ETag = %q; want 412 with the confirmed ETag", w.Code, w.Header().Get("ETag"))
	}
}
