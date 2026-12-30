// The native gateway: the controller, its enforcement handler and the native
// proxy, served by the project's own net/http data-plane server. Its command
// line is in command.go.

package gateway

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/admin"
	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/connections"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// Exit statuses of the native run command.
const (
	exitStopped    = 0 // stopped gracefully and completely
	exitFailed     = 1 // could not start, the data plane failed or the security log was refused
	exitForced     = 2 // a second signal ended the graceful stop
	exitIncomplete = 3 // the graceful stop did not complete
)

// runNative starts the gateway, serves until the first interrupt or
// termination signal, then stops it gracefully. A second signal forces the
// process to exit at once. Every diagnostic is a JSON log line on out.
func runNative(configPath string, modules *module.Registry, out io.Writer) int {
	output := newDiagnostics(out)
	defer output.flush()
	defer audit.Flush(lastLines) // first: its lines go through output
	logger := slog.New(slog.NewJSONHandler(output, nil))
	slog.SetDefault(logger)
	// A write to a stderr whose reader has ended would end the process.
	signal.Ignore(syscall.SIGPIPE)
	// Signals are taken before startup, so one that arrives while the
	// gateway is starting stops it gracefully once it has started.
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	stops := output.stops(signals)
	// SIGHUP reloads the data listener's certificate (no effect on Windows);
	// one pending signal is enough, as a reload reads the files as they are.
	hangups := make(chan os.Signal, 1)
	signal.Notify(hangups, syscall.SIGHUP)
	defer signal.Stop(hangups)

	settings, err := LoadSettings(configPath)
	if err != nil {
		logger.Error("configuration refused", "error", err)
		return exitFailed
	}
	settings = settings.WithModules(modules)
	g, err := startNative(*settings.native, logger)
	if err != nil {
		logger.Error("startup failed", "error", err)
		return exitFailed
	}
	return g.serve(hangups, stops, output, logger)
}

// serve runs the started gateway until a stop signal, the end of its data listener or
// a security log that no later attempt can open, stops it and returns the exit status.
// A second signal ends the wait for that stop.
func (g *nativeGateway) serve(hangups, stops <-chan os.Signal, output *diagnostics, logger *slog.Logger) int {
	// The loop below can be waiting for stderr when one of the two ends the run.
	ended, refused := make(chan error, 1), make(chan error, 1)
	go func() {
		select {
		case err := <-g.served:
			output.release()
			ended <- err
		case <-g.refused:
			output.release()
			refused <- g.controller.Audit().OpenErr()
		}
	}()
	g.announce()
	status, incomplete := exitStopped, exitIncomplete
	for running := true; running; {
		select {
		case <-hangups:
			if log := g.controller.Audit(); g.certificate != nil && log.Register() {
				g.certificate.reload(log)
				log.Release()
			}
		case sig := <-stops:
			logger.Info("stopping", "signal", sig.String())
			running = false
		// The data plane is the gateway: without it the process stops
		// rather than serve the Admin API alone.
		case err := <-ended:
			logger.Error("the data listener failed; stopping", "error", err)
			status, running = exitFailed, false
		// The stop cannot save the records of a log that never opened, and the cause
		// is the refusal, as at a start.
		case err := <-refused:
			logger.Error("the security log was refused; stopping", "error", err)
			status, incomplete, running = exitFailed, exitFailed, false
		}
	}
	stopped := make(chan error, 1)
	go func() {
		stopped <- g.stop()
	}()
	select {
	case <-stops:
		logger.Error("forced exit: a second signal arrived before the graceful stop completed")
		return exitForced
	case err := <-stopped:
		if err != nil {
			logger.Error("stop incomplete", "error", err)
			return incomplete
		}
	}
	logger.Info("stopped")
	return status
}

type nativeGateway struct {
	deployment *deployment
	controller *controller.Controller
	data       *http.Server
	redirect   *http.Server // nil without a redirect listener
	// certificate is the data listener's; nil when it serves plain HTTP.
	certificate *servingCertificate
	// served receives the data-plane server's Serve result; done closes when
	// the stop begins.
	served chan error
	// refused closes when a later attempt to open the security log is refused for good.
	refused <-chan struct{}
	done    chan struct{}
	stop    func() error
	// announce logs where the gateway listens and whether it admits requests.
	announce func()
	// draining makes /readyz answer 503; set for delay before the
	// listeners stop, all of which then share grace.
	draining *atomic.Bool
	grace    time.Duration
	delay    time.Duration
}

// startNative opens the deployment for cfg and serves it: the controller with
// its Admin API, and the data plane. Nothing listens before the controller
// holds the database and has published, or refused to publish, the effective
// policy, and the data-plane address is bound before the Admin API starts, so
// a failure leaves nothing served. When it returns an error, everything it
// acquired is released.
func startNative(cfg nativeConfig, logger *slog.Logger) (*nativeGateway, error) {
	d, err := openDeployment(cfg, logger)
	if err != nil {
		return nil, err
	}
	return serveDeployment(d, logger)
}

// serveDeployment binds and serves an opened deployment: the data plane and
// its redirect, metrics and health listeners. When it returns an error, the
// deployment is stopped and every listener it bound is closed.
func serveDeployment(d *deployment, logger *slog.Logger) (*nativeGateway, error) {
	cfg := d.config
	c := d.controller
	listener, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return nil, errors.Join(classify(ErrListen, fmt.Errorf("data listener: %w", err)), c.Stop())
	}
	redirectListener, err := listenRedirect(cfg.redirect)
	if err != nil {
		return nil, errors.Join(err, listener.Close(), c.Stop())
	}
	serving := admin.ServesTLS
	if d.certificate == nil {
		serving = admin.ServesPlain
	}
	metricsListener, healthListener, err := d.listen(serving)
	if err != nil {
		return nil, errors.Join(err, closeListeners(listener, redirectListener), c.Stop())
	}
	listener = connections.CapPerAddress(listener, cfg.maxConnections, cfg.perAddress, c.Observations().ConnectionRefused)
	if redirectListener != nil {
		// The redirect listener faces the same clients as the data listener.
		redirectListener = connections.Cap(redirectListener, cfg.maxConnections, c.Observations().Refuser(monitor.ListenerRedirect))
	}
	server := cfg.server()
	server.countError = c.Observations().HTTP2Error
	// HTTP/2 only over TLS, negotiated by ALPN: a plain listener serves
	// HTTP/1 alone, so a client cannot start HTTP/2 by prior knowledge.
	server.HTTP2 = server.HTTP2 && d.certificate != nil
	if d.certificate != nil {
		listener = tls.NewListener(listener, d.certificate.config(server.HTTP2))
	}
	// #nosec G112 -- server.Apply below sets the header and other timeouts
	data := &http.Server{
		Handler:  d.enforcement,
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	server.Apply(data)
	g := &nativeGateway{deployment: d, controller: c, data: data, certificate: d.certificate, served: make(chan error, 1), refused: c.Audit().Refused(), done: make(chan struct{}),
		draining: &d.draining, grace: d.config.shutdownGrace, delay: d.config.shutdownDelay}
	// A second stop, from a signal or the run loop, returns the first's result.
	g.stop = sync.OnceValue(g.shutdown)
	go func() {
		err := connections.Serve(g.data, listener)
		// Readiness drops with the data plane, before the run loop acts on it.
		g.draining.Store(true)
		g.served <- err
	}()
	d.serve(metricsListener, healthListener)
	if redirectListener != nil {
		g.redirect = redirectServer(cfg.redirect.Origin, c.Observations(), server)
		d.auxWG.Go(func() {
			serveAuxiliary("redirect", g.redirect, redirectListener, &d.failures, logger)
		})
	}
	if g.certificate != nil {
		d.auxWG.Go(func() {
			g.certificate.watchExpiry(c.Audit(), g.done)
		})
	}
	d.awaitRecords()

	transport := "http"
	if g.certificate != nil {
		transport = "https"
	}
	g.announce = func() {
		logger.Info("listening", "data", listener.Addr().String(), "transport", transport, "http2", server.HTTP2, "admin", cfg.controller.AdminListen, "metrics", metricsListener.Addr().String(), "health", d.healthListen)
		d.logAdmission(logger)
	}
	return g, nil
}
