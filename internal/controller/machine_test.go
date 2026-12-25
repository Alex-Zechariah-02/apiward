// The rig of the state machine tests: one deployment in a synctest bubble that
// a random sequence of changes, faults, stops and waits acts on. After each
// step the real controller is compared with the small model in
// machine_model_test.go. A longer search: go test -run Machine -rapid.checks=N.

package controller

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A normal run stays short. RAPID_CHECKS and -rapid.checks still decide: the
// one is looked for here, the other is parsed after this.
func TestMain(m *testing.M) {
	if _, chosen := os.LookupEnv("RAPID_CHECKS"); !chosen {
		if err := flag.Set("rapid.checks", "4"); err != nil {
			panic(err)
		}
	}
	m.Run()
}

// trouble is what is wrong with the deployment now.
type trouble string

const (
	healthy trouble = ""
	// refused fails the write of every change.
	refused trouble = "refused"
	// unreceipted loses the receipt that a change's record was written.
	unreceipted trouble = "unreceipted"
	// unpublished loses the receipt that a change was put in force.
	unpublished trouble = "unpublished"
	// full lets the database file grow no more.
	full trouble = "full"
	// logless fails the security log; only a build with fault points has it.
	logless trouble = "logless"
)

// stops reports whether f can stop a change.
func (f trouble) stops() bool { return f == refused || f == full || f == logless }

// rig is one deployment and its model.
type rig struct {
	*model
	base string // holds dir and the images of a crash
	dir  string
	c    *Controller
	// probe is called at each look at a request's context and each log line.
	probe func()
	// ctx is of the bubble, which rapid's own context is not.
	ctx   context.Context
	fault trouble
	// shaky is set when a fault may have stopped protected admission; a
	// restart without a fault ends it.
	shaky bool
	// lossy is set once the security log failed: the stop then says so.
	lossy bool
	// armed is the file whose presence arms a build's fault point; "" for none.
	armed string
	// late is set where no deadline timer runs: requests find what is over.
	late bool
	// lead is the clock step that the deadlines set since the start carry,
	// wall the present one, and high the latest time the gateway has seen.
	lead, wall time.Duration
	high       time.Time
	// unsure is until when an outage by a clock set back may last.
	unsure time.Time
	keys   int
	calls  []*call
	gone   []*call // answers that history no longer keeps
	// examined is the number of versions when history was last compared.
	examined int
	// moves are the changes a machine draws from.
	moves []string
}

// hooked is a log handler that only calls the rig's probe.
type hooked struct{ r *rig }

func (h hooked) Enabled(context.Context, slog.Level) bool { return true }
func (h hooked) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h hooked) WithGroup(string) slog.Handler            { return h }
func (h hooked) Handle(context.Context, slog.Record) error {
	h.r.look()
	return nil
}

func (r *rig) look() {
	if r.probe != nil {
		r.probe()
	}
}

// probed is a request context that calls look whenever it is read.
type probed struct {
	context.Context
	look func()
}

func (p probed) Done() <-chan struct{} {
	p.see()
	return p.Context.Done()
}

func (p probed) Err() error {
	p.see()
	return p.Context.Err()
}

// see looks only on the goroutine of the change. The database driver reads the
// context on goroutines of its own too, at moments that no sequence repeats.
func (p probed) see() {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		frame, more := frames.Next()
		if strings.Contains(frame.Function, ".(*Controller).") {
			p.look()
			return
		}
		if !more {
			return
		}
	}
}

// machine runs random sequences of the actions that build returns. Each
// sequence has its own bubble; a failure leaves the bubble as a value,
// because rapid reads it on the goroutine that called the property.
func machine(t *testing.T, build func(*rig) map[string]func(*rapid.T)) {
	t.Helper()
	issued := newEnv(t) // the issuer's key file, shared by every sequence
	rapid.Check(t, func(rt *rapid.T) {
		var failure any
		synctest.Test(t, func(t *testing.T) {
			defer func() { failure = recover() }()
			r := newRig(t, issued.dir)
			defer r.discard(t)
			actions := build(r)
			if err := r.open(); err != nil {
				t.Fatal(err)
			}
			actions[""] = r.check
			rt.Repeat(actions)
			r.finish(rt)
		})
		if failure != nil {
			panic(failure)
		}
	})
}

// seeded is a database made once, at the time each bubble starts.
var seeded struct {
	sync.Mutex
	data []byte
}

func newRig(t *testing.T, issuer string) *rig {
	t.Helper()
	base, err := os.MkdirTemp(issuer, "rig")
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{model: newModel(), ctx: t.Context(), base: base, dir: filepath.Join(base, "0")}
	if err := os.Mkdir(r.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(r.dir, "gateway.db")
	seeded.Lock()
	defer seeded.Unlock()
	if seeded.data == nil {
		storetest.Seed(t, database, variant{rate: lowRate}.policy(), storetest.Options{Administrator: "root"})
		if seeded.data, err = os.ReadFile(database); err != nil {
			t.Fatal(err)
		}
	} else if err := os.WriteFile(database, seeded.data, 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) open() error {
	e := env{dir: r.dir, database: filepath.Join(r.dir, "gateway.db")}
	cfg := e.controllerConfig()
	cfg.JWT.Keys[0].PublicKeyFile = filepath.Join(filepath.Dir(r.base), "issuer.pem")
	cfg.AuditAppend = true
	c, err := Prepare(cfg, slog.New(hooked{r}))
	if err != nil {
		return err
	}
	// Below the setting's lower bound, so that a short sequence prunes.
	c.config.HistoryKeep = keep
	if err := r.arm(false); err != nil {
		return err
	}
	r.c, r.fault, r.shaky, r.lossy, r.lead, r.ahead = c, healthy, false, false, 0, max(0, r.wall)
	return c.Open()
}

// discard ends the bubble's goroutines and removes the files.
func (r *rig) discard(t *testing.T) {
	r.probe = nil
	var stopped error
	if r.c != nil {
		stopped = r.c.Stop()
	}
	if err := os.RemoveAll(r.base); err != nil {
		t.Errorf("removing the deployment (stop: %v): %v", stopped, err)
	}
}

// restart stops the gateway, lets away pass, sets the recorded time ahead by
// back (which is what a clock set back by that much looks like) and starts it.
func (r *rig) restart(t *rapid.T, away, back time.Duration) {
	before, faulty, served := r.c.Current(), r.fault != healthy || r.lossy, r.sign()
	if err := r.c.Stop(); err != nil && !faulty {
		t.Fatalf("stop: %v", err)
	}
	synctest.Sleep(away)
	if back > 0 {
		r.regress(t, back)
	}
	if err := r.open(); err != nil {
		t.Fatalf("start: %v", err)
	}
	r.settle()
	r.reopened()
	r.unsure = time.Time{}
	if past := r.high.Add(-store.ClockTolerance); r.now().Before(past) {
		// A recovery that waits looks again within a minute.
		r.unsure = past.Add(lastRetry + time.Second)
	}
	after := r.c.Current()
	if before != nil && after != nil && r.sign() == served && before.ID() != after.ID() {
		t.Fatalf("a restart changed the generation from %s to %s", before.ID(), after.ID())
	}
}
