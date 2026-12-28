// The window that a start after a crash looks back over covers the longest a
// request can live, and a deadline set by the host is not a client that left.

package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Every bound of a request's life moves the window by the time it can add.
func TestOutcomeWindowFollowsEveryBound(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	window := func(section, name, value string) time.Duration {
		t.Helper()
		cfg, err := parseConfig(configDocument(t, dir, func(s map[string]any) {
			if name != "" {
				gatewaytest.Section(s, section)[name] = value
			}
		}))
		if err != nil {
			t.Fatal(err)
		}
		return cfg.controller.AuditOutcomeWindow
	}
	defaults := window("", "", "")
	for _, tc := range []struct {
		section, name string
		value         string
		moved         time.Duration
	}{
		{"data", "read_header_timeout", "8s", 8*time.Second - defaultReadHeader},
		{"data", "write_timeout", "40s", 40*time.Second - defaultWrite},
		{"upstream", "dial_timeout", "9s", 9*time.Second - defaultDial},
		{"upstream", "response_header_timeout", "11s", 2 * (11*time.Second - defaultUpstreamWait)},
		{"upstream", "read_idle_timeout", "12s", 12*time.Second - defaultUpstreamWait},
	} {
		if got := window(tc.section, tc.name, tc.value) - defaults; got != tc.moved {
			t.Errorf("%s.%s %s moved the window by %v, want %v", tc.section, tc.name, tc.value, got, tc.moved)
		}
	}
}

// After a crash, an admission just inside the longest life of a request is
// settled as unknown; one just outside it is left alone.
func TestCrashSettlesTheLongestRequest(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	settings := e.NativeSettings()
	data, upstream := gatewaytest.Section(settings, "data"), gatewaytest.Section(settings, "upstream")
	data["read_header_timeout"], data["write_timeout"] = "1s", "2s"
	upstream["dial_timeout"], upstream["response_header_timeout"], upstream["read_idle_timeout"] = "3s", "4s", "5s"
	e.WriteNative(settings)
	const longest = (1 + 2 + 3 + 2*4 + 5) * time.Second

	stopped := time.Now().UTC().Add(-time.Minute)
	inside, outside := audit.NewRequestID(), audit.NewRequestID()
	var crashed bytes.Buffer
	encoder := json.NewEncoder(&crashed)
	for i, event := range []audit.Event{
		{Time: stopped.Add(-longest - time.Millisecond), Kind: audit.RequestAdmitted, RequestID: outside},
		{Time: stopped.Add(-longest + time.Millisecond), Kind: audit.RequestAdmitted, RequestID: inside},
		{Time: stopped, Kind: audit.RequestRejected, RequestID: audit.NewRequestID()},
	} {
		event.Schema = audit.EventSchema
		event.Seq = uint64(i + 1)
		event.ID = fmt.Sprintf("crashed-%d", event.Seq)
		if err := encoder.Encode(event); err != nil {
			t.Fatal(err)
		}
	}
	head := sha256.Sum256(append(make([]byte, sha256.Size), crashed.Bytes()...))
	trailer := audit.Event{Schema: audit.EventSchema, ID: "crashed-4", Seq: 4, Kind: audit.KindChain, Time: stopped, Digest: fmt.Sprintf("%x", head)}
	if err := encoder.Encode(trailer); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.AuditLog, crashed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	openEmbedded(e)
	events := e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.FindEvent(events, audit.RequestUnknown, inside) != nil
	})
	if gatewaytest.FindEvent(events, audit.RequestUnknown, inside) == nil {
		t.Error("an admission inside the window has no request.outcome_unknown")
	}
	if gatewaytest.FindEvent(events, audit.RequestUnknown, outside) != nil {
		t.Error("an admission outside the window was settled")
	}
}

// A host that puts a deadline on its requests ends a slow upstream's exchange
// itself: the outcome is the upstream's timeout, not a client that left.
func TestHostDeadlineIsAnUpstreamTimeout(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	settings := e.NativeSettings()
	// Longer than requestTimeout, so only the host's deadline can end the wait.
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
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		lib.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(host.Close)
	resp, err := (&http.Client{Timeout: requestTimeout}).Get(host.URL + "/a/x")
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("answer %d, want %d", resp.StatusCode, http.StatusGatewayTimeout)
	}
	outcome := auditRecord(e, resp.Header.Get("X-Request-Id"), audit.RequestForwarded)
	if !failedOutcome(outcome, http.StatusGatewayTimeout, "upstream_timeout", "outcome_unknown") {
		t.Fatalf("outcome recorded as %v", outcome)
	}
}
