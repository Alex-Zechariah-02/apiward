// The package's own printer: diagnose puts a line on a ring of 64 and returns at
// once, and a goroutine that lives only while lines wait gives them to the default
// slog handler, so nothing that logs here waits for whoever reads the log. A line
// equal to the last one, its time aside, is counted; the count goes out with the
// next different line, with Flush or with the first repeat after a minute. A line
// that a full ring drops, or whose output fails, is counted too: the next line
// carries that count, which is forgotten only once its output succeeded.

package audit

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	lineLimit   = 1 << 10 // bytes of a line's message and fields
	repeatPause = time.Minute
)

// diagnostics is the one printer of the process.
var diagnostics = &printer{
	ctx:     context.Background(),
	handler: func() slog.Handler { return slog.Default().Handler() },
}

// diagnose logs message with args, which are as for slog.Log, and returns at once.
func diagnose(level slog.Level, message string, args ...any) {
	diagnostics.print(level, message, args...)
}

// Flush returns when every line is out or after d has passed.
func Flush(d time.Duration) {
	diagnostics.flush(d)
}

// logLine is one line, held as text and numbers alone.
type logLine struct {
	time    time.Time
	level   slog.Level
	message string
	fields  []slog.Attr
}

// printer gives lines to handler on a goroutine of its own, so a handler may block
// forever without a caller waiting.
type printer struct {
	ctx     context.Context // of every call of handler: no caller's, as none waits
	handler func() slog.Handler
	mu      sync.Mutex
	ring    [64]logLine
	head    int             // the slot of the oldest line
	size    int             // lines in the ring
	lost    uint64          // lines dropped or failed, not reported yet
	last    logLine         // the line last taken; equals of it are counted
	again   int             // equals of last, not reported yet
	due     time.Time       // the first equal of last after it reports the count
	busy    bool            // drain runs
	idle    []chan struct{} // closed when drain ends
}

// newLine is the line of message and args, cut to lineLimit bytes; the fields after
// the cut are left out.
func newLine(level slog.Level, message string, args ...any) logLine {
	l := logLine{time: time.Now(), level: level, message: cut(message, lineLimit)}
	left := lineLimit - len(l.message)
	for _, field := range slog.Group("", args...).Value.Group() {
		left -= len(field.Key)
		if left <= 0 {
			break
		}
		if kind := field.Value.Kind(); kind == slog.KindAny || kind == slog.KindString {
			field.Value = slog.StringValue(cut(field.Value.String(), left))
		}
		left -= len(field.Value.String())
		if left < 0 {
			break
		}
		l.fields = append(l.fields, field)
	}
	return l
}

// cut is a copy of at most limit bytes of text that ends at a rune border.
func cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return strings.Clone(text[:limit])
}

// equal reports whether l and other are the same but for their time.
func (l logLine) equal(other logLine) bool {
	return l.level == other.level && l.message == other.message && slices.EqualFunc(l.fields, other.fields, slog.Attr.Equal)
}

// print puts a line on the ring, or counts it.
func (p *printer) print(level slog.Level, message string, args ...any) {
	l := newLine(level, message, args...)
	p.mu.Lock()
	defer p.mu.Unlock()
	if l.equal(p.last) {
		p.again++
		if l.time.Before(p.due) {
			return
		}
		p.repeats()
	} else {
		p.repeats()
		if p.push(l) {
			p.last = l
		}
	}
	p.due = l.time.Add(repeatPause)
	p.start()
}

// repeats puts the count of the equal lines on the ring; it stays owed while the
// ring is full. The caller holds mu.
func (p *printer) repeats() {
	if p.again > 0 && p.size < len(p.ring) {
		p.push(newLine(p.last.level, "security log message repeated", "times", p.again, "message", p.last.message))
		p.again = 0
	}
}

// push appends l to the ring, or counts it as lost when the ring is full. The
// caller holds mu.
func (p *printer) push(l logLine) bool {
	if p.size == len(p.ring) {
		p.lost++
		return false
	}
	p.ring[(p.head+p.size)%len(p.ring)] = l
	p.size++
	return true
}

// start runs drain unless it runs already; the caller holds mu.
func (p *printer) start() {
	if !p.busy {
		p.busy = true
		go p.drain()
	}
}

// drain puts the lines out, oldest first, each with the number of lines lost so far,
// and ends once nothing is left. With no line to carry it the number goes out
// alone; once that fails, it waits for the next line.
func (p *printer) drain() {
	p.mu.Lock()
	defer p.mu.Unlock()
	refused := false
	for {
		var l logLine
		alone := false
		switch {
		case p.size > 0:
			l = p.ring[p.head]
			p.ring[p.head] = logLine{}
			p.head = (p.head + 1) % len(p.ring)
			p.size--
		case p.again > 0 && len(p.idle) > 0:
			p.repeats()
			continue
		case p.lost > 0 && !refused:
			alone = true
			l = newLine(slog.LevelWarn, "security log messages dropped")
		default:
			p.busy = false
			if len(p.idle) > 0 {
				p.last = logLine{} // all is told: an equal line is new again
			}
			for _, done := range p.idle {
				close(done)
			}
			p.idle = nil
			return
		}
		lost := p.lost
		p.mu.Unlock()
		shown, err := p.show(l, lost)
		p.mu.Lock()
		switch {
		case shown:
			p.lost -= lost
		case alone:
			refused = true
		case err != nil:
			p.lost++
		}
	}
}

// show gives l to the handler, with the number of lines lost before it, and reports
// whether it went out; a line below the handler's level does not, without an error.
func (p *printer) show(l logLine, lost uint64) (bool, error) {
	handler := p.handler()
	if !handler.Enabled(p.ctx, l.level) {
		return false, nil
	}
	record := slog.NewRecord(l.time, l.level, l.message, 0)
	record.AddAttrs(l.fields...)
	if lost > 0 {
		record.AddAttrs(slog.Uint64("lines_dropped", lost))
	}
	err := handler.Handle(p.ctx, record)
	return err == nil, err
}

// flush lets a repeat count out and returns once drain has ended, or once d has
// passed.
func (p *printer) flush(d time.Duration) {
	done := make(chan struct{})
	p.mu.Lock()
	p.idle = append(p.idle, done)
	p.start()
	p.mu.Unlock()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}
