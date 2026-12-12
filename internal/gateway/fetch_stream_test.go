// Fetch live event stream: a stalled viewer cannot block enforcement.

package gateway

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

func TestFetchStalledViewerCannotBlockEnforcement(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	controller, _ := serveNative(e, e.Policy(e.A, true), forwardTimeouts)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	address, err := net.ResolveTCPAddr("tcp", e.Admin)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := net.DialTCP("tcp", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	// A deliberately small receive buffer makes the viewer's TCP backpressure
	// real without a large traffic fixture or any fixed-port listener.
	if err := connection.SetReadBuffer(1024); err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodGet, "/admin/events/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = e.Admin
	request.Header.Set("Accept", "text/event-stream")
	request.AddCookie(&http.Cookie{Name: gatewaytest.AdminCookie, Value: admin.Cookie})
	if err := request.Write(connection); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The stream never ends, so closing its body would read until the deadline;
	// the cleanup closes the connection instead.
	if response.StatusCode != http.StatusOK {
		t.Fatalf("stream: %d", response.StatusCode)
	}
	// Whether the viewer falls behind depends on how fast the stream writes
	// and on the host's socket buffers, so events are recorded until the
	// gateway counts a drop.
	recorded := 0
	for streamDrops(t, controller.Observations()) == 0 {
		if recorded >= 100_000 {
			t.Fatalf("no event dropped after %d recorded for a stalled viewer", recorded)
		}
		for range 1000 {
			controller.Observations().Record(audit.Event{RequestID: fmt.Sprint(recorded), Time: time.Now().UTC(), Method: "GET", Path: "/a/" + strings.Repeat("x", 200), API: "a", Operation: "read-a", Decision: "forwarded", Stage: "FORWARD", Status: http.StatusOK})
			recorded++
		}
	}
	start := time.Now()
	if code, body := e.Get("/a/actual-probe"); code != http.StatusOK {
		t.Fatalf("stalled viewer affected admission: %d %s", code, body)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("viewer delayed admission: %v", elapsed)
	}
	e.AssertReceipts(1, 0, 0)
	// The backlog the stall left (megabytes of socket buffer on Linux) drains
	// through the small buffer too slowly on a busy host, so the viewer now
	// reads at a normal size. The gateway writes the drop notice with the next
	// frame after the backlog; each write may wait streamWriteWait (5 s).
	if err := connection.SetReadBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	if err := connection.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(response.Body)
	dropped := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "event: dropped" {
			dropped = true
			continue
		}
		if dropped {
			dropped = false
			if strings.HasPrefix(line, "data: ") {
				var notice struct {
					Count uint64 `json:"count"`
				}
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &notice); err != nil || notice.Count == 0 {
					t.Fatalf("drop notice: %s (%v)", line, err)
				}
				return
			}
		}
	}
	t.Fatalf("viewer loss was not disclosed: %v", scanner.Err())
}

// streamDrops reads gateway_event_stream_dropped_total from observed's metrics.
func streamDrops(t *testing.T, observed *monitor.Observations) uint64 {
	t.Helper()
	reply := httptest.NewRecorder()
	monitor.Metrics(observed, func() []monitor.Gauge { return nil }).ServeHTTP(reply, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for line := range strings.Lines(reply.Body.String()) {
		if value, found := strings.CutPrefix(strings.TrimSpace(line), "gateway_event_stream_dropped_total "); found {
			count, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return count
		}
	}
	t.Fatal("no gateway_event_stream_dropped_total in the metrics")
	return 0
}
