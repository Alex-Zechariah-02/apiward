// A stop never waits for whoever reads stderr.

package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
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
		served  bool // the data listener fails
		want    int
	}{
		"complete":        {func() error { return nil }, 1, false, exitStopped},
		"incomplete":      {func() error { return errors.New("test: open work") }, 1, false, exitIncomplete},
		"second signal":   {nil, 2, false, exitForced}, // the stop never ends
		"failed listener": {func() error { return nil }, 0, true, exitFailed},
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
			g := &nativeGateway{stop: test.stop, served: make(chan error, 1), announce: func() { logger.Info("listening") }}
			if test.served {
				g.served <- errors.New("test: the listener failed")
			}
			start, status := time.Now(), make(chan int, 1)
			go func() {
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
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("the exit took %v", took)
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

// A stop that logs more lines than may wait keeps the last ones, which say how it
// ended, and counts the others.
func TestBurstKeepsTheLastLines(t *testing.T) {
	t.Parallel()
	out := &reader{}
	out.mu.Lock() // nobody reads
	d := newDiagnostics(out)
	d.release()
	for i := range waitingLines + 100 {
		if _, err := fmt.Fprintf(d, "line %d\n", i); err != nil {
			t.Fatal(err)
		}
	}
	out.mu.Unlock()
	turn := &line{written: make(chan struct{})}
	d.lines <- turn
	<-turn.written
	if last := fmt.Sprintf("line %d\n", waitingLines+99); !strings.HasSuffix(out.String(), last) {
		t.Error("the last line is missing")
	}
	var lines int
	for text := range strings.Lines(out.String()) {
		if strings.HasPrefix(text, "line ") {
			lines++
			continue
		}
		var report struct {
			Time  time.Time
			Lines int
		}
		if err := json.Unmarshal([]byte(text), &report); err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if report.Time.IsZero() {
			t.Errorf("%q has no time, as every other line has", text)
		}
		lines += report.Lines
	}
	if lines != waitingLines+100 {
		t.Errorf("%d lines written or counted, want %d", lines, waitingLines+100)
	}
}

func (r *reader) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.text.String()
}
