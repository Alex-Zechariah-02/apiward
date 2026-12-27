// Fetch event streams and traffic.

package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

func TestFetchStreamSessionLifetime(t *testing.T) {
	t.Parallel()
	for _, logout := range []bool{true, false} {
		t.Run(fmt.Sprintf("logout_%t", logout), func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			gatewaytest.Seed(t, e.Database, e.Policy(e.A, true), gatewaytest.SeedOptions{})
			settings := e.NativeSettings()
			if !logout {
				// The stream ends by the real clock: 10 s covers the sign-in and its start on a loaded host.
				gatewaytest.Section(settings, "gateway")["admin_session_lifetime"] = "10s"
			}
			e.WriteNative(settings)
			e.Start(gatewaytest.Binaries.Plain)
			admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
			request, err := http.NewRequest(http.MethodGet, "http://"+e.Admin+"/admin/events/stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, pair := range gatewaytest.Pairs(t, admin.Headers(e)) {
				request.Header.Set(pair[0], pair[1])
			}
			request.Header.Set("Accept", "text/event-stream")
			client := &http.Client{Timeout: 30 * time.Second}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatalf("stream: %d", response.StatusCode)
			}
			if logout {
				if code, _, _ := e.As(admin, "DELETE", "/admin/session", ""); code != http.StatusNoContent {
					t.Fatalf("logout: %d", code)
				}
				e.Get("/a/after-logout")
			}
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatalf("stream outlived session: %v (%s)", err, body)
			}
			if strings.Contains(string(body), "event: request") {
				t.Fatalf("request disclosed after logout: %s", body)
			}
		})
	}
}

func TestFetchEventsAndTraffic(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	token := gatewaytest.Issuer.TokenFor(t, "alice")
	resp, _ := e.Exchange("GET", "/a/first?password=never-record-this", "", "", "Authorization", "Bearer "+token)
	ref := resp.Header.Get("X-Request-Id")
	e.Get("/a/second")
	e.Get("/missing")
	code, body, _ := e.As(admin, "GET", "/admin/events?ref="+ref, "")
	var page struct {
		Items []map[string]any `json:"items"`
		Next  string           `json:"next"`
	}
	if code != http.StatusOK {
		t.Fatalf("events: %d %s", code, body)
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil || len(page.Items) != 1 {
		t.Fatalf("lookup: %s (%v)", body, err)
	}
	event := page.Items[0]
	wantKeys := []string{"request_id", "time", "method", "path", "operation", "api", "subject", "roles", "client_address", "decision", "status", "stage", "code", "generation", "checks", "version", "temporary_rules", "duration_ms", "upstream", "forwarded_path"}
	if len(event) != len(wantKeys) {
		t.Errorf("event fields: %v", event)
	}
	for _, key := range wantKeys {
		if _, ok := event[key]; !ok {
			t.Errorf("missing %s", key)
		}
	}
	if event["path"] != "/a/first" || event["subject"] != "alice" || event["decision"] != "allowed" || event["stage"] != "forward" || event["client_address"] != "127.0.0.1" || event["code"] != nil || event["upstream"] != "A" {
		t.Errorf("event: %v", event)
	}
	if strings.Contains(body, token) || strings.Contains(body, "never-record-this") {
		t.Fatal("credentials or query leaked")
	}
	for query, count := range map[string]int{"subject=alice": 1, "operation=read-a": 2, "decision=refused": 2, "decision=allowed": 1, "decision=failed": 0, "decision=upstream_failed": 0, "limit=1": 1, "subject=nobody": 0} {
		code, body, _ = e.As(admin, "GET", "/admin/events?"+query, "")
		if code != http.StatusOK || json.Unmarshal([]byte(body), &page) != nil || len(page.Items) != count {
			t.Errorf("%s: %d %s", query, code, body)
		}
	}
	_, body, _ = e.As(admin, "GET", "/admin/events?limit=1", "")
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatal(err)
	}
	if page.Next == "" {
		t.Fatal("no continuation cursor")
	}
	code, body, _ = e.As(admin, "GET", "/admin/events?limit=100&after="+page.Next, "")
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatal(err)
	}
	if code != http.StatusOK || len(page.Items) != 2 {
		t.Errorf("continuation: %d %s", code, body)
	}
	for _, query := range []string{"limit=0", "limit=101", "limit=1&limit=2", "decision=bogus", "unknown=x", "after=bad", "bad%zz=x&limit=1"} {
		if code, body, _ := e.As(admin, "GET", "/admin/events?"+query, ""); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", query, code, body)
		}
	}
	for _, window := range []string{"60", "300", "3600"} {
		code, body, _ = e.As(admin, "GET", "/admin/traffic?window="+window, "")
		var traffic struct {
			Total, Allowed, Refused int
			ByAPI                   []map[string]any `json:"by_api"`
			Reasons                 []map[string]any `json:"refusal_reasons"`
			Seconds                 []map[string]any `json:"per_second"`
		}
		if code != http.StatusOK || json.Unmarshal([]byte(body), &traffic) != nil || traffic.Total != 3 || traffic.Allowed != 1 || traffic.Refused != 2 || len(traffic.ByAPI) != 2 || len(traffic.Reasons) != 2 || len(traffic.Seconds) == 0 {
			t.Errorf("traffic: %d %s", code, body)
		}
		for _, group := range traffic.ByAPI {
			if _, ok := group["api"].(string); !ok {
				t.Errorf("traffic api is not a string: %v", group)
			}
		}
	}
	// The insights come from the same requests: the busiest endpoints (an
	// unrouted request is not one), who was refused, the window before and the
	// response time per chart interval.
	code, body, _ = e.As(admin, "GET", "/admin/traffic?window=60", "")
	var insights struct {
		ByOperation []struct {
			Operation, API          string
			Total, Allowed, Refused int
		} `json:"by_operation"`
		TopRefused []struct {
			Kind, ID   string
			Refused    int
			LatestCode string `json:"latest_code"`
		} `json:"top_refused"`
		Previous *struct{ Total, Allowed, Refused int } `json:"previous"`
		Latency  []struct {
			Count int     `json:"count"`
			P50   float64 `json:"p50_ms"`
			P95   float64 `json:"p95_ms"`
		} `json:"latency"`
		CoversFrom string `json:"covers_from"`
		Complete   bool   `json:"complete"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &insights) != nil {
		t.Fatalf("traffic insights: %d %s", code, body)
	}
	if len(insights.ByOperation) != 1 || insights.ByOperation[0].Operation != "read-a" || insights.ByOperation[0].Total != 2 || insights.ByOperation[0].Allowed != 1 || insights.ByOperation[0].Refused != 1 {
		t.Errorf("busiest endpoints: %s", body)
	}
	if len(insights.TopRefused) != 1 || insights.TopRefused[0].Kind != "address" || insights.TopRefused[0].ID != "127.0.0.1" || insights.TopRefused[0].Refused != 2 || insights.TopRefused[0].LatestCode != "not_found" {
		t.Errorf("most refused: %s", body)
	}
	if insights.Previous != nil || insights.Complete || insights.CoversFrom == "" {
		t.Errorf("freshly started process must omit previous and mark window incomplete: %s", body)
	}
	counted := 0
	for _, entry := range insights.Latency {
		counted += entry.Count
		if entry.P50 > entry.P95 {
			t.Errorf("median above the 95th percentile: %s", body)
		}
	}
	if counted != 3 {
		t.Errorf("latency intervals count %d requests, want 3: %s", counted, body)
	}
	for _, query := range []string{"window=1", "window=60&window=300", "unknown=x", "bad%zz=x&window=60"} {
		if code, _, _ := e.As(admin, "GET", "/admin/traffic?"+query, ""); code != http.StatusBadRequest {
			t.Errorf("traffic %s: %d", query, code)
		}
	}
	if code, _, _ := e.AdminSend("GET", "/admin/events", ""); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated events: %d", code)
	}
}

func TestFetchEventStreams(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	e.Interruptible = true // the streams must not hold a graceful stop
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, true), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	client := &http.Client{Timeout: 25 * time.Second}
	var streams []*http.Response
	t.Cleanup(func() {
		for _, response := range streams {
			response.Body.Close()
		}
	})
	for i := range monitor.MaxStreams + 1 {
		req, err := http.NewRequest(http.MethodGet, "http://"+e.Admin+"/admin/events/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < len(admin.Headers(e)); j += 2 {
			h := admin.Headers(e)
			req.Header.Set(h[j], h[j+1])
		}
		req.Header.Set("Accept", "text/event-stream")
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, response)
		if i == monitor.MaxStreams {
			if response.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("ninth stream: %d", response.StatusCode)
			}
			// The refused view is counted where an operator looks.
			scrape, err := client.Get("http://" + e.Metrics + "/metrics")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(scrape.Body)
			scrape.Body.Close()
			if err != nil || !strings.Contains(string(body), "gateway_admin_failures_total{reason=\"streams\"} 1\n") {
				t.Errorf("refused stream not counted (%v)", err)
			}
			continue
		}
		if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("stream %d: %d %v", i, response.StatusCode, response.Header)
		}
	}
	e.Get("/a/stream-test")
	scanner := bufio.NewScanner(streams[0].Body)
	found := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			var event map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event); err != nil {
				t.Fatal(err)
			}
			if event["path"] != "/a/stream-test" {
				t.Fatalf("stream payload: %s", line)
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no request event: %v", scanner.Err())
	}
	// Open streams must not hold a graceful stop until its grace runs out:
	// the stop completes well within the default grace.
	stopping := time.Now()
	e.Shutdown()
	if took := time.Since(stopping); took >= controller.ShutdownWait {
		t.Fatalf("graceful stop with open streams took %s", took)
	}
}
