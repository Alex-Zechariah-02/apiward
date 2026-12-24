// data.write_timeout bounds the whole forward, so every admission has its
// outcome inside the window that a start after a crash looks back over.

package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestForwardEndsAtWriteTimeout(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "data")["write_timeout"] = "1s"
	// Longer than requestTimeout, so only the write timeout can end the wait.
	gatewaytest.Section(settings, "upstream")["response_header_timeout"] = "5m"
	e.WriteNative(settings)
	free := make(chan struct{})
	e.A.Handle = func(http.ResponseWriter, *http.Request) bool {
		<-free
		return false
	}
	lib := openEmbedded(e)
	t.Cleanup(func() { close(free) })
	if err := lib.Start(); err != nil {
		t.Fatal(err)
	}
	// The host's own server sets no write timeout, so the client sees the answer.
	host := httptest.NewServer(lib)
	t.Cleanup(host.Close)
	resp, err := (&http.Client{Timeout: requestTimeout}).Get(host.URL + "/a/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("answer %d, want %d", resp.StatusCode, http.StatusGatewayTimeout)
	}
	// The gateway ended the exchange: the client did not leave.
	ev := auditRecord(e, resp.Header.Get("X-Request-Id"), "request.forwarded")
	if ev == nil || ev["decision"] != "upstream_failure" || ev["reason"] != "outcome_unknown" {
		t.Fatalf("outcome recorded as %v", ev)
	}
}
