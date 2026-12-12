// Waiting for a condition with a deadline, and a process output buffer
// readable while the process writes it.

package gatewaytest

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

// WaitFor polls cond until it holds or the limit passes.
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

// snapshot is the output so far and the channel the next write closes.
func (b *LogBuffer) snapshot() (string, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.changed == nil {
		b.changed = make(chan struct{})
	}
	return b.buf.String(), b.changed
}

// String is everything written so far.
func (b *LogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
