// A stop never waits for whoever reads stderr.

package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"
)

// reader is a stderr that somebody reads.
type reader struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (r *reader) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.text.Write(p)
}

func TestStopDoesNotWaitForStderr(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		stop    func() error
		signals int
		want    int
	}{
		"complete":      {func() error { return nil }, 1, exitStopped},
		"incomplete":    {func() error { return errors.New("test: open work") }, 1, exitIncomplete},
		"second signal": {nil, 2, exitForced}, // the stop never ends
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stderr, signals := make(unread), make(chan os.Signal, 2)
			t.Cleanup(func() {
				close(stderr)
				close(signals)
			})
			if test.stop == nil {
				test.stop = func() error {
					<-stderr
					return nil
				}
			}
			output := newDiagnostics(stderr)
			logger := slog.New(slog.NewJSONHandler(output, nil))
			stuck := make(chan struct{})
			go func() {
				close(stuck)
				logger.Error("a line that nobody reads")
			}()
			<-stuck
			for range test.signals {
				signals <- os.Interrupt
			}
			status := make(chan int, 1)
			go func() {
				g := &nativeGateway{stop: test.stop, served: make(chan error)}
				status <- g.serve(nil, output.stops(signals), output, logger)
				output.flush()
				close(status)
			}()
			for _, want := range []int{test.want, 0} { // the status, then the end of the flush
				select {
				case got := <-status:
					if got != want {
						t.Errorf("exit status %d, want %d", got, want)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("the exit waits for stderr")
				}
			}
		})
	}
}

// unread is a stderr that nobody reads until it closes.
type unread chan struct{}

func (u unread) Write(p []byte) (int, error) {
	<-u
	return len(p), nil
}

// With somebody who reads, every line arrives, in order: before the call that logs
// it returns while the gateway serves, and before the exit during a stop.
func TestLogLinesKeepTheirOrder(t *testing.T) {
	t.Parallel()
	out := &reader{}
	d := newDiagnostics(out)
	var want bytes.Buffer
	for i := range 2 * waitingLines / 3 {
		text := fmt.Appendf(nil, "line %d\n", i)
		want.Write(text)
		if i == waitingLines/3 {
			d.release()
		}
		if _, err := d.Write(text); err != nil {
			t.Fatal(err)
		}
		if i < waitingLines/3 && out.String() != want.String() {
			t.Fatalf("line %d was not written when its call returned", i)
		}
	}
	d.flush()
	if got := out.String(); got != want.String() {
		t.Errorf("written:\n%s\nwant:\n%s", got, want.String())
	}
}

func (r *reader) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.text.String()
}
