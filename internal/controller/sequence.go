// An ending that runs once, in its own goroutine, and that several callers wait
// for with a bound: the stop of a controller, or the release of an Open that
// was given up.

package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// errOverdue makes the result of a stop that went past its bound an error, also
// when every step was done in the end.
var errOverdue = errors.New("the stop bound had passed")

// openStep is the step at which an ending that still goes on is.
type openStep struct{ step string }

func (e *openStep) Error() string { return "the stop goes on: still to " + e.step }

type sequence struct {
	once sync.Once
	mu   sync.Mutex // guards step, failed and log
	step string
	// failed holds the errors of the steps so far.
	failed []error
	log    *audit.AuditLog // set once its drain has begun
	by     time.Time       // the end of the bound; used only by the sequence
	clock  *time.Timer     // closes due at by
	due    chan struct{}   // closed when the bound has passed
	ended  chan struct{}   // closed after the last step
	logger *slog.Logger
}

func newSequence(logger *slog.Logger) *sequence {
	return &sequence{due: make(chan struct{}), ended: make(chan struct{}), logger: logger}
}

// start sets the bound of the rest of the sequence, AuditDrainWait from now.
func (s *sequence) start() {
	s.by = time.Now().Add(audit.AuditDrainWait)
	s.clock = time.AfterFunc(audit.AuditDrainWait, func() { close(s.due) })
}

// do runs one step; its error does not keep the later ones from running.
func (s *sequence) do(step string, run func() error) {
	s.mu.Lock()
	s.step = step
	s.mu.Unlock()
	if err := run(); err != nil {
		s.mu.Lock()
		s.failed = append(s.failed, fmt.Errorf("could not %s: %w", step, err))
		s.mu.Unlock()
	}
}

// run runs steps in the sequence's own goroutine, once. After the bound nobody may
// wait for the result any more, so it is logged.
func (s *sequence) run(steps func()) {
	s.once.Do(func() {
		go func() {
			defer close(s.ended)
			steps()
			s.finish()
		}()
	})
}

// finish judges the sequence, whose result then never changes.
func (s *sequence) finish() {
	s.do("end within the stop bound", func() error {
		if !time.Now().Before(s.by) {
			return errOverdue
		}
		return nil
	})
	if !s.clock.Stop() {
		s.logger.Error("the stop ended after its bound", "error", errors.Join(s.failed...))
	}
}

// wait returns the result once the sequence has ended, or, when the bound passes
// first, what is still open then.
func (s *sequence) wait() error {
	select {
	case <-s.ended:
	case <-s.due:
	}
	return s.state()
}

// state is the result of a sequence that has ended, or what is still open now;
// nil before the first step.
func (s *sequence) state() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.ended:
		return errors.Join(s.failed...)
	default:
	}
	if s.step == "" {
		return nil
	}
	open := append(slices.Clone(s.failed), &openStep{s.step})
	if s.log != nil {
		open = append(open, s.log.Ended())
	}
	return errors.Join(open...)
}

// holdings is what Open acquired. The database is nil when it did not open.
type holdings struct {
	log   *audit.AuditLog
	store *store.DB
	lock  *os.File
}

// drain starts the end of the log within the sequence's bound; the channel
// closes when its last producer has returned.
func (s *sequence) drain(log *audit.AuditLog) <-chan struct{} {
	idle := log.Drain(s.by)
	s.mu.Lock()
	s.log = log
	s.mu.Unlock()
	return idle
}

// release gives h back in the reverse order of its locks. The log ends once no
// worker can change its files, however long that takes, so no other process can
// take the deployment before; ctx only carries values.
func (s *sequence) release(ctx context.Context, h holdings) {
	if h.log != nil {
		s.do("end the audit log", func() error {
			<-s.drain(h.log)
			return h.log.Close(context.WithoutCancel(ctx))
		})
	}
	if h.store != nil {
		s.do("close the database", h.store.Close)
	}
	if h.lock != nil {
		s.do("release the deployment lock", h.lock.Close)
	}
}
