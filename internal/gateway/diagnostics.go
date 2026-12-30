// The log lines of the run command. While the gateway serves, a line is on stderr
// before the call that logs it goes on, so a crash loses none. Once a stop begins,
// nothing waits for stderr any more: whoever reads it may have stopped reading, and
// a stop has its own bound. The lines keep their order.

package gateway

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

const (
	// waitingLines bounds the lines that wait for stderr during a stop.
	waitingLines = 4096
	// lastLines is how long the exit waits for the lines still waiting: enough for a
	// stderr that somebody reads, and no delay to notice for one that nobody reads.
	lastLines = 20 * time.Millisecond
)

type diagnostics struct {
	lines    chan *line
	once     sync.Once
	stopping chan struct{} // closed once nothing waits for stderr any more
	dropped  atomic.Uint64 // the lines that found no room, not reported yet
}

type line struct {
	text    []byte // nil for none: flush waits for its turn alone
	err     error  // set before written closes
	written chan struct{}
}

func newDiagnostics(out io.Writer) *diagnostics {
	d := &diagnostics{lines: make(chan *line, waitingLines), stopping: make(chan struct{})}
	go func() {
		for l := range d.lines {
			if n := d.dropped.Swap(0); n > 0 {
				_, l.err = fmt.Fprintf(out, "{\"time\":%q,\"level\":\"WARN\",\"msg\":\"log lines dropped, stderr was not read\",\"lines\":%d}\n", time.Now().Format(time.RFC3339Nano), n)
			}
			if l.text != nil && l.err == nil {
				_, l.err = out.Write(l.text)
			}
			close(l.written)
		}
	}()
	return d
}

// Write hands p on in order and, until release, waits until it is written.
func (d *diagnostics) Write(p []byte) (int, error) {
	l := &line{text: slices.Clone(p), written: make(chan struct{})}
	select {
	case d.lines <- l:
	case <-d.stopping:
		d.push(l)
		return len(p), nil
	}
	select {
	case <-l.written:
		if l.err != nil {
			return 0, l.err
		}
	case <-d.stopping:
	}
	return len(p), nil
}

// push adds l without waiting. In a full queue the oldest line makes room, since the
// last ones say how the stop ended.
func (d *diagnostics) push(l *line) {
	for {
		select {
		case d.lines <- l:
			return
		default:
		}
		select {
		case old := <-d.lines:
			close(old.written)
			d.dropped.Add(1)
		default:
		}
	}
}

// release ends every wait for stderr, also those under way.
func (d *diagnostics) release() { d.once.Do(func() { close(d.stopping) }) }

// flush waits until the lines so far are written, at most lastLines.
func (d *diagnostics) flush() {
	limit := time.NewTimer(lastLines)
	defer limit.Stop()
	l := &line{written: make(chan struct{})}
	select {
	case d.lines <- l:
	case <-limit.C:
		return
	}
	select {
	case <-l.written:
	case <-limit.C:
	}
}

// flushLines waits until the security log's own lines are out, at most lastLines and
// never past ctx.
func flushLines(ctx context.Context) {
	wait := lastLines
	if end, bounded := ctx.Deadline(); bounded {
		wait = min(wait, time.Until(end))
	}
	if ctx.Err() == nil {
		audit.Flush(wait)
	}
}

// stops passes the stop signals on. The first one releases stderr at once, since
// the gateway itself can be waiting there.
func (d *diagnostics) stops(signals <-chan os.Signal) <-chan os.Signal {
	passed := make(chan os.Signal, 2)
	go func() {
		for sig := range signals {
			d.release()
			select {
			case passed <- sig:
			default:
			}
		}
	}()
	return passed
}
