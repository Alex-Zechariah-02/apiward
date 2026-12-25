// The log of module panics: its cause, its request and its limit.

package pipeline

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A panic of a module's check is logged once with the module, the request,
// the value and the stack; the answer does not name them.
func TestModulePanicIsLogged(t *testing.T) {
	// Serial: temporarily owns the process-wide default logger.
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	code, _, record, _ := serve(t, map[string]string{"authorise_a": "panic"}, Limits{})
	if code != http.StatusServiceUnavailable {
		t.Fatalf("answer %d, want %d", code, http.StatusServiceUnavailable)
	}
	var line struct {
		Msg, Module, Panic, Stack string
		Request                   string `json:"request_id"`
	}
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("want one log line, got %q (%v)", logs.String(), err)
	}
	if line.Msg != "panic in module" || line.Module != "authorise_a" || line.Request != record["request_id"] || line.Panic != "check" || !strings.Contains(line.Stack, "probeCheck.Check") {
		t.Fatalf("log %s\nrecord %v", logs.String(), record)
	}
}

// Each module has its own line a minute, and the next line counts the panics
// that had none.
func TestModulePanicsAreLimited(t *testing.T) {
	t.Parallel()
	var p panics
	start := time.Now()
	for i, step := range []struct {
		module string
		after  time.Duration
		want   uint64
	}{
		{"a", 0, 1}, {"a", time.Second, 0}, {"b", time.Second, 1}, {"a", panicReport - 1, 0}, {"a", panicReport, 3}, {"a", panicReport + 1, 0},
	} {
		if got := p.due(step.module, start.Add(step.after)); got != step.want {
			t.Errorf("step %d: %s after %v covers %d panics, want %d", i, step.module, step.after, got, step.want)
		}
	}
}
