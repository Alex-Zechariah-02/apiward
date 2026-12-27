// Published gauge samples of one name stay under one TYPE line even when another name separates them.

package monitor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestMetricsGroupsPublishedGaugeSamples(t *testing.T) {
	gauges := func() []Gauge {
		return []Gauge{
			{Name: "a_total", Value: 1, Labels: []string{"label", "x"}},
			{Name: "b", Value: 3},
			{Name: "a_total", Value: 2, Labels: []string{"label", "y"}},
		}
	}
	reply := httptest.NewRecorder()
	Metrics(New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs), gauges).ServeHTTP(reply, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	text := reply.Body.String()
	if count := strings.Count(text, "# TYPE a_total gauge\n"); count != 1 {
		t.Fatalf("%d TYPE lines for a_total; want 1\n%s", count, text)
	}
	for _, want := range []string{
		`a_total{label="x"} 1`,
		`a_total{label="y"} 2`,
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("exposition lacks %s\n%s", want, text)
		}
	}
}
