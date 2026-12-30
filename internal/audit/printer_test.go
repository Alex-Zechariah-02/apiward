// The printer of the package: no caller waits for the reader of the log, and each
// line that does not go out is counted.

package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"
)

// sink is a handler that runs act for each line, given with its number from 1, and
// keeps the lines that act took in out.
type sink struct {
	level slog.Level
	act   func(n int) error
	calls int
	out   []string
}

func (s *sink) Enabled(_ context.Context, level slog.Level) bool { return level >= s.level }
func (s *sink) WithAttrs([]slog.Attr) slog.Handler               { return s }
func (s *sink) WithGroup(string) slog.Handler                    { return s }

func (s *sink) Handle(_ context.Context, r slog.Record) error {
	s.calls++
	if s.act != nil {
		if err := s.act(s.calls); err != nil {
			return err
		}
	}
	var text strings.Builder
	text.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		fmt.Fprintf(&text, " %s", a)
		return true
	})
	s.out = append(s.out, text.String())
	return nil
}

// printing is a printer that gives its lines to s.
func printing(s *sink) *printer {
	return &printer{ctx: context.Background(), handler: func() slog.Handler { return s }}
}

// expect compares the lines that went out with want.
func (s *sink) expect(t *testing.T, want ...string) {
	t.Helper()
	synctest.Wait()
	if !slices.Equal(s.out, want) {
		t.Errorf("lines\n%s\nwant\n%s", strings.Join(s.out, "\n"), strings.Join(want, "\n"))
	}
}

// clog makes p's handler block at a first line until release, and fills the ring
// behind it with the lines 1 to 64.
func clog(p *printer, s *sink) (release func()) {
	gate, act := make(chan struct{}), s.act
	s.act = func(n int) error {
		if n == 1 {
			<-gate
		}
		if act == nil {
			return nil
		}
		return act(n)
	}
	p.print(slog.LevelError, "line", "n", 0)
	synctest.Wait()
	for n := range len(p.ring) {
		p.print(slog.LevelError, "line", "n", n+1)
	}
	return func() { close(gate) }
}

func TestPrinterNeverBlocks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		s := &sink{act: func(int) error {
			<-gate
			return nil
		}}
		p := printing(s)
		for n := range 200 {
			p.print(slog.LevelError, "line", "n", n)
		}
		synctest.Wait()
		if s.calls != 1 {
			t.Errorf("%d lines given to a handler that never returned, want 1", s.calls)
		}
		close(gate)
	})
}

// During each of the first outputs two more lines arrive for the one free slot.
func TestPrinterReportsDropsWithTheNextLine(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const early, busy = 6, 10
		var p *printer
		next := 65
		s := &sink{act: func(n int) error {
			if n > 1 && n <= 1+busy {
				for range 2 {
					p.print(slog.LevelError, "line", "n", next)
					next++
				}
			}
			return nil
		}}
		p = printing(s)
		release := clog(p, s)
		for range early {
			p.print(slog.LevelError, "line", "n", next)
			next++
		}
		release()
		want := []string{"line n=0", "line n=1 lines_dropped=6"}
		for n := 2; n <= 64; n++ {
			line := fmt.Sprintf("line n=%d", n)
			if n <= 1+busy {
				line += " lines_dropped=1"
			}
			want = append(want, line)
		}
		for n := range busy {
			want = append(want, fmt.Sprintf("line n=%d", 65+early+2*n))
		}
		s.expect(t, want...)
	})
}

func TestPrinterKeepsAFailedCount(t *testing.T) {
	t.Parallel()
	failure := errors.New("test: output failed")
	t.Run("with a line", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			s := &sink{act: func(n int) error {
				if n == 2 {
					return failure
				}
				return nil
			}}
			p := printing(s)
			release := clog(p, s)
			for n := range 3 {
				p.print(slog.LevelError, "late", "n", n)
			}
			release()
			want := []string{"line n=0", "line n=2 lines_dropped=4"}
			for n := 3; n <= 64; n++ {
				want = append(want, fmt.Sprintf("line n=%d", n))
			}
			s.expect(t, want...)
		})
	})
	// The number goes out alone once, and then with the next line.
	t.Run("alone", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			failing := 1
			s := &sink{act: func(int) error {
				if failing > 0 {
					failing--
					return failure
				}
				return nil
			}}
			p := printing(s)
			p.print(slog.LevelError, "a")
			s.expect(t, "security log messages dropped lines_dropped=1")
			failing, s.out = 2, nil
			p.print(slog.LevelError, "b")
			s.expect(t)
			p.print(slog.LevelError, "c")
			s.expect(t, "c lines_dropped=1")
		})
	})
}

func TestPrinterFoldsRepeats(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &sink{}
		p := printing(s)
		same := func(times int) {
			for range times {
				p.print(slog.LevelError, "a", "error", errors.New("x"))
				<-time.After(time.Millisecond) // the lines differ in their time
			}
		}
		same(4)
		s.expect(t, "a error=x")
		p.print(slog.LevelError, "a", "error", errors.New("y"))
		want := []string{"a error=x", "security log message repeated times=3 message=a", "a error=y"}
		s.expect(t, want...)
		same(2)
		<-time.After(repeatPause)
		same(1)
		want = append(want, "a error=x", "security log message repeated times=2 message=a")
		s.expect(t, want...)
		same(1)
		p.flush(time.Second)
		want = append(want, "security log message repeated times=1 message=a")
		s.expect(t, want...)
		same(1)
		s.expect(t, append(want, "a error=x")...)
	})
}

func TestPrinterBoundsALine(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("€", lineLimit) // three bytes each
	for name, tc := range map[string]struct {
		message string
		args    []any
		fields  int
	}{
		"message": {long, []any{"error", "x"}, 0},
		"error":   {"failed", []any{"n", 1, "error", errors.New(long), "file", "f"}, 2},
		"text":    {"failed", []any{"a", long[:600], "b", long[:600]}, 2},
		"number":  {long[:1020], []any{"n", 123456}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLine(slog.LevelError, tc.message, tc.args...)
			size, valid := len(l.message), utf8.ValidString(l.message)
			for _, f := range l.fields {
				size += len(f.Key) + len(f.Value.String())
				valid = valid && utf8.ValidString(f.Value.String())
			}
			if size > lineLimit || size < lineLimit-8 || !valid || len(l.fields) != tc.fields {
				t.Errorf("%d bytes, valid text %t, %d fields; want at most %d bytes, whole runes and %d fields", size, valid, len(l.fields), lineLimit, tc.fields)
			}
		})
	}
}

func TestFlushEndsInTime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const bound = 20 * time.Millisecond
		gate := make(chan struct{})
		s := &sink{act: func(int) error {
			<-gate
			return nil
		}}
		p := printing(s)
		p.print(slog.LevelError, "a")
		p.print(slog.LevelError, "b")
		start := time.Now()
		p.flush(bound)
		if waited := time.Since(start); waited != bound {
			t.Errorf("a flush behind a blocked handler took %v, want %v", waited, bound)
		}
		waits := p.idle
		if p.flush(bound); p.idle != waits {
			t.Error("each flush behind a blocked handler leaves a wait of its own")
		}
		time.AfterFunc(bound/2, func() { close(gate) })
		start = time.Now()
		p.flush(bound)
		if waited := time.Since(start); waited != bound/2 || len(s.out) != 2 {
			t.Errorf("a flush took %v with %d lines out, want %v and 2", waited, len(s.out), bound/2)
		}
	})
}

// A handler that shows errors alone gets nothing else, not even a number of lost
// lines, which waits for the next error.
func TestPrinterKeepsTheHandlersLevel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &sink{level: slog.LevelError, act: func(n int) error {
			if n == 1 {
				return errors.New("test: output failed")
			}
			return nil
		}}
		p := printing(s)
		p.print(slog.LevelError, "a")
		p.print(slog.LevelInfo, "b")
		s.expect(t)
		p.print(slog.LevelError, "c")
		s.expect(t, "c lines_dropped=1")
	})
}
