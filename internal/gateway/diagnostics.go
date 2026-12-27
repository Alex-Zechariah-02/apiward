// The log lines of the run command. While the gateway serves, a line is on stderr
// before the call that logs it goes on, so a crash loses none. Once a stop begins,
// nothing waits for stderr any more: whoever reads it may have stopped reading, and
// a stop has its own bound. The lines keep their order.

package gateway

import (
	"io"
	"os"
	"slices"
	"sync"
	"time"
)

const (
	// waitingLines bounds the lines that wait for stderr during a stop.
	waitingLines = 256
	// lastLines is how long the exit waits for the lines still waiting.
	lastLines = 100 * time.Millisecond
)

type diagnostics struct {
	lines    chan *line
	once     sync.Once
	stopping chan struct{} // closed once nothing waits for stderr any more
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
			if l.text != nil {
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
		select {
		case d.lines <- l:
		default: // nobody has read stderr for that many lines
		}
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
