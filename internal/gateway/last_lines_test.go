// The security log's own lines at the stop of an embedded gateway: they are out before
// Stop returns, and nobody waits for a reader that does not read.

package gateway

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// lineHandler gives each line to take, which returns when the line is out.
type lineHandler struct {
	slog.Handler
	take func(message string)
}

func (h lineHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h lineHandler) Handle(_ context.Context, r slog.Record) error {
	h.take(r.Message)
	return nil
}

// linesTo gives the lines of the default logger to take until the test ends.
func linesTo(t *testing.T, take func(message string)) {
	t.Helper()
	before := slog.Default()
	slog.SetDefault(slog.New(lineHandler{Handler: slog.DiscardHandler, take: take}))
	t.Cleanup(func() { slog.SetDefault(before) })
}

// closedLog is an embedded gateway whose log is not open, for want of its folder.
func closedLog(t *testing.T) (*gatewaytest.Env, *Embedded) {
	t.Helper()
	e, cfg := loaded(t, filepath.Join("logs", "audit.log"))
	lib, err := OpenEmbedded(Settings{native: &cfg}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return e, lib
}

func TestStopPrintsTheLastLines(t *testing.T) {
	// Serial: replaces the default logger.
	stopped, printed := make(chan struct{}), make(chan bool, 16)
	stopping := make(chan struct{})
	linesTo(t, func(string) {
		select {
		case <-stopping:
		default:
			return
		}
		// The line stays on its way until Stop waits for it, or has returned without.
		for goroutines("audit.Flush(") == 0 {
			select {
			case <-stopped:
				printed <- false
				return
			default:
			}
		}
		printed <- true
	})
	e, lib := closedLog(t)
	// The last attempt to open the log is the stop's, and meets another cause.
	if err := os.WriteFile(filepath.Join(e.Dir, "logs"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	close(stopping)
	err := lib.Stop(t.Context())
	close(stopped)
	if !errors.Is(err, ErrIncomplete) {
		t.Errorf("stop: %v, want ErrIncomplete", err)
	}
	select {
	case ok := <-printed:
		if !ok {
			t.Error("Stop returned before the last line was out")
		}
	case <-time.After(requestTimeout):
		t.Error("the stop printed no line")
	}
}

func TestStopDoesNotWaitForItsReader(t *testing.T) {
	// Serial: replaces the default logger.
	read := make(chan struct{})
	linesTo(t, func(string) { <-read })
	defer close(read)
	_, lib := closedLog(t)
	stopped := make(chan error, 1)
	go func() { stopped <- lib.Stop(context.Background()) }()
	select {
	case err := <-stopped:
		if !errors.Is(err, ErrIncomplete) {
			t.Errorf("stop: %v, want ErrIncomplete", err)
		}
	case <-time.After(2 * requestTimeout):
		t.Fatal("the stop waits for whoever reads its lines")
	}
	// A call whose context has ended returns at once, however often it is made.
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	began := time.Now()
	for range 100 {
		if err := lib.Stop(ended); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("stop: %v, want ErrIncomplete", err)
		}
	}
	if took := time.Since(began); took >= 100*lastLines {
		t.Errorf("100 calls took %v, as if each waited %v", took, lastLines)
	}
}
