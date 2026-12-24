// Waiting for a condition with a deadline, and a process output buffer
// readable while the process writes it.

package gatewaytest

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func WaitFor(t *testing.T, limit time.Time, what string, cond func() bool) {
	t.Helper()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(time.Until(limit))
	defer timer.Stop()
	for !cond() {
		select {
		case <-ticker.C:
		case <-timer.C:
			if !cond() {
				t.Fatalf("timed out waiting for %s", what)
			}
			return
		}
	}
}

// LogBuffer collects a controller's log output.
// No limit: the whole output is kept so a failing test can print it.
type LogBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	changed chan struct{}
}

// Write appends p; the process writes its output here.
func (b *LogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.buf.Write(p)
	if b.changed == nil {
		b.changed = make(chan struct{})
	}
	close(b.changed)
	b.changed = make(chan struct{})
	return n, err
}

// Logged returns the first log line whose message is message, or nil when the
// output holds none.
func (b *LogBuffer) Logged(message string) map[string]any {
	for line := range strings.Lines(b.String()) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			continue // plain text: a crash, a race report or a command's own output
		}
		if fields["msg"] == message {
			return fields
		}
	}
	return nil
}

// snapshot is the output so far and the channel the next write closes.
func (b *LogBuffer) snapshot() (string, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.changed == nil {
		b.changed = make(chan struct{})
	}
	return b.buf.String(), b.changed
}

func (b *LogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
