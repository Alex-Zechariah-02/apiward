// The gateway embedded in a host program: the host serves the data plane on
// its own server, the gateway keeps everything else (Admin API, metrics,
// database, audit log, start and stop). Opened, then started once, then
// stopped once; requests are admitted only while started.

package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/Alex-Zechariah-02/apiward/internal/admin"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

type embedState uint8

const (
	embedOpened embedState = iota
	embedStarted
	embedStopped
)

// Embedded is one gateway whose data plane a host program serves. Its
// methods are safe for concurrent use.
type Embedded struct {
	deployment *deployment
	logger     *slog.Logger
	calls      calls

	mu    sync.Mutex
	state embedState

	stopOnce sync.Once
	stopped  chan struct{} // closed once the stop has ended, with stopErr set
	stopErr  error
}

// OpenEmbedded opens the deployment settings name, as the run command would,
// without binding any listener. Until Start, every request is refused with
// 503 gateway_unavailable and recorded.
func OpenEmbedded(settings Settings, logger *slog.Logger) (*Embedded, error) {
	if settings.native == nil {
		return nil, classify(ErrConfig, errors.New("the settings were not loaded"))
	}
	if logger == nil {
		return nil, classify(ErrConfig, errors.New("a logger is required"))
	}
	if unapplied := hostIgnored(settings.native.file.Data); len(unapplied) > 0 {
		refused := make([]error, 0, len(unapplied))
		for _, name := range unapplied {
			refused = append(refused, refuse(name, fmt.Errorf("%s would not apply: the host program serves the data plane", name)))
		}
		return nil, classify(ErrConfig, errors.Join(refused...))
	}
	d, err := openDeployment(*settings.native, logger)
	if err != nil {
		return nil, err
	}
	d.enforcement.Hold(true)
	return &Embedded{deployment: d, logger: logger, state: embedOpened, calls: calls{idle: make(chan struct{}, 1)}, stopped: make(chan struct{})}, nil
}

// Start binds the metrics listener, starts the Admin API and then admits
// requests. It succeeds at most once (ErrStarted), never after Stop began
// (ErrStopped); when it fails otherwise (ErrListen), the gateway is stopped
// and released.
func (e *Embedded) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch e.state {
	case embedOpened:
	case embedStopped:
		return classify(ErrStopped, errors.New("the gateway was stopped"))
	case embedStarted:
		return classify(ErrStarted, errors.New("the gateway was already started"))
	default:
		return classify(ErrStopped, errors.New("the gateway lifecycle state is unknown"))
	}
	metricsListener, healthListener, err := e.deployment.listen(admin.HostServes)
	if err != nil {
		e.state = embedStopped
		ctx, cancel := context.WithTimeout(context.Background(), controller.ShutdownWait)
		defer cancel()
		return errors.Join(err, e.stop(ctx))
	}
	e.state = embedStarted
	e.deployment.serve(metricsListener, healthListener)
	e.deployment.enforcement.Hold(false)
	e.logger.Info("listening", "metrics", metricsListener.Addr().String(), "health", e.deployment.healthListen, "admin", e.deployment.config.controller.AdminListen,
		"data", "served by the host program; data.listen is not bound")
	e.deployment.logAdmission(e.logger)
	return nil
}

// ServeHTTP runs the data plane: the full request pipeline for every request.
// Once Stop has waited for the calls in progress, a later call is refused
// 503 before it reaches the pipeline, whose audit log is closing.
func (e *Embedded) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !e.calls.enter() {
		pipeline.Unavailable(w)
		return
	}
	defer e.calls.leave()
	e.deployment.enforcement.ServeHTTP(w, r)
}

// Server returns the host's data-plane server with the configured header
// size, timeouts and protocols already set, serving handler (nil: the
// gateway itself); its HTTP/2 protocol errors are counted in the gateway's
// metrics. The host sets only its address or listener and TLS, so it cannot
// forget the bounds that stop slow and oversized clients.
func (e *Embedded) Server(handler http.Handler) *http.Server {
	if handler == nil {
		handler = e
	}
	s := e.deployment.config.server()
	s.countError = e.deployment.controller.Observations().HTTP2Error
	server := &http.Server{Handler: handler} // #nosec G112 -- Apply sets the header and other timeouts
	s.Apply(server)
	return server
}

// hostIgnored names the data-plane settings that only the gateway's own
// listener applies: a host program's server has its own TLS, connection
// limit and addresses. data.listen stays required and is never bound.
func hostIgnored(d dataSettings) []string {
	var names []string
	for _, s := range []struct {
		name string
		set  bool
	}{
		{"data.tls", d.TLS != nil},
		{"data.redirect_http", d.RedirectHTTP != nil},
		{"data.max_connections", d.MaxConnections != nil},
		{"data.max_connections_per_address", d.MaxPerAddress != nil},
		{"data.listen_all_interfaces", d.ListenAllInterfaces},
	} {
		if s.set {
			names = append(names, s.name)
		}
	}
	return names
}

// Stop ends admission (later requests are refused with 503), waits for
// ServeHTTP calls in progress while /readyz answers 503, then stops the
// metrics and health listeners and the Admin API, writes the queued audit
// events and closes the database. The gateway stops once. ctx bounds only
// this call's wait: when it ends first, Stop returns ErrIncomplete and the
// stop goes on, holding the audit log and the database until every request
// has ended, and a later or concurrent call waits for the same stop. Once
// it has ended, every call returns its result: nil only when every step
// completed, else ErrIncomplete. It also releases a gateway that was never started.
func (e *Embedded) Stop(ctx context.Context) error {
	e.mu.Lock()
	e.state = embedStopped
	// Admission has ended when Stop returns, even if the stop has yet to begin.
	e.deployment.enforcement.Hold(true)
	e.mu.Unlock()
	return e.stop(ctx)
}

func (e *Embedded) stop(ctx context.Context) error {
	e.stopOnce.Do(func() {
		go func() {
			defer close(e.stopped)
			e.stopErr = e.shutdown(ctx)
		}()
	})
	select {
	case <-e.stopped:
		return e.stopErr
	case <-ctx.Done():
	}
	// Both may be ready: the stop's own result comes first.
	select {
	case <-e.stopped:
		return e.stopErr
	default:
		return classify(ErrIncomplete, fmt.Errorf("the stop goes on, %d requests in progress: %w", e.calls.active.Load(), ctx.Err()))
	}
}

// shutdown runs the one stop. first is the first caller's context: until it
// ends, a request that arrives is refused by the pipeline and recorded.
func (e *Embedded) shutdown(first context.Context) error {
	e.deployment.controller.BeginStop()
	// Requests write audit events until they return, so the audit log closes
	// only after the last one, however long the callers of Stop wait.
	if e.calls.wait(first) != nil {
		if err := e.calls.wait(context.WithoutCancel(first)); err != nil {
			return classify(ErrIncomplete, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(first), controller.ShutdownWait)
	defer cancel()
	if err := e.deployment.finish(ctx); err != nil {
		return classify(ErrIncomplete, err)
	}
	return nil
}

type callsState int32

const (
	callsOpen callsState = iota
	callsDraining
	callsClosed
)

// calls counts ServeHTTP calls in progress so that Stop can wait for them.
type calls struct {
	active atomic.Int64
	state  atomic.Int32  // callsState: open -> draining -> closed
	idle   chan struct{} // buffered; signalled when active reaches zero once draining
}

// enter counts a call in, or refuses it once the calls are closed. A call
// that counted itself before closed was set is one wait still waits for.
func (q *calls) enter() bool {
	q.active.Add(1)
	if callsState(q.state.Load()) == callsClosed {
		q.leave()
		return false
	}
	return true
}

func (q *calls) leave() {
	if q.active.Add(-1) == 0 && callsState(q.state.Load()) != callsOpen {
		select {
		case q.idle <- struct{}{}:
		default:
		}
	}
}

// wait returns once no call is in progress and no later call can enter, or
// ctx's error. A call that entered after draining began is refused by the
// pipeline; wait waits for it too, then closes the calls and waits again for
// any that counted itself in before seeing them closed. When ctx ends first
// the calls are closed all the same, and a further wait waits for the rest.
func (q *calls) wait(ctx context.Context) error {
	q.state.CompareAndSwap(int32(callsOpen), int32(callsDraining))
	err := q.drain(ctx)
	q.state.CompareAndSwap(int32(callsDraining), int32(callsClosed))
	if err != nil {
		return err
	}
	return q.drain(ctx)
}

func (q *calls) drain(ctx context.Context) error {
	// No bound of its own: shutdown sets it through ctx.
	for q.active.Load() != 0 {
		select {
		case <-q.idle:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
