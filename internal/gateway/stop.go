// Stopping the gateway: listeners first, then the upstream connections, then
// the controller with its audit log and database. finish holds the steps the
// standalone and the embedded gateway share.

package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// upstreams is the upstream proxy as a deployment owns it: its idle
// connections close when the deployment stops.
type upstreams interface{ Close() }

// shutdown stops the gateway gracefully. /readyz answers 503 first, for the
// configured delay while every listener still serves, so a load balancer
// stops sending requests; then the data and redirect listeners stop accepting
// connections and their requests in progress finish while the published policy
// stays in force, admission ends, the health and metrics listeners stop, the
// idle upstream connections close, then the controller stops its Admin API the
// same way, writes the audit events queued until then and closes the
// database. Requests in progress on every listener share one wait of grace;
// the audit drain keeps its own AuditDrainWait. It returns nil only when
// every step completed.
func (g *nativeGateway) shutdown() error {
	g.draining.Store(true)
	time.Sleep(g.delay)
	close(g.done)
	ctx, cancel := context.WithTimeout(context.Background(), g.grace)
	defer cancel()
	var errs []error
	// RegisterOnShutdown runs BeginStop only after http.Server.Shutdown has
	// closed the data listener socket, while active requests are still
	// draining: no new connection meets 503, Serve returns http.ErrServerClosed,
	// and /admin/status reports stopping throughout the drain.
	g.data.RegisterOnShutdown(g.controller.BeginStop)
	if err := g.data.Shutdown(ctx); err != nil {
		// Requests still running are cut off; their clients see their
		// connections close.
		errs = append(errs, fmt.Errorf("data listener shutdown: %w", err), g.data.Close())
	}
	// Idempotent: ensures BeginStop completed before the remaining listeners stop.
	g.controller.BeginStop()
	if g.redirect != nil {
		if err := g.redirect.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("redirect listener shutdown: %w", err), g.redirect.Close())
		}
	}
	errs = append(errs, g.deployment.finish(ctx))
	return errors.Join(errs...)
}

// serve serves the metrics listener and, unless nil, the health listener
// until finish stops them.
func (d *deployment) serve(metrics, health net.Listener) {
	d.auxWG.Go(func() {
		serveAuxiliary("metrics", d.metrics, metrics, &d.failures, d.logger)
	})
	if health != nil {
		d.auxWG.Go(func() {
			serveAuxiliary("health", d.health, health, &d.failures, d.logger)
		})
	}
}

// finish stops what the standalone and the embedded gateway share, once the
// data plane has drained: the health and metrics listeners, so /readyz keeps
// answering 503 throughout the drain, then the idle upstream connections.
// The controller stops last, so no listener answers after the database and
// the audit log close.
func (d *deployment) finish(ctx context.Context) error {
	var errs []error
	if d.health != nil {
		if err := d.health.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("health listener shutdown: %w", err), d.health.Close())
		}
	}
	if err := d.metrics.Shutdown(ctx); err != nil {
		errs = append(errs, fmt.Errorf("metrics listener shutdown: %w", err), d.metrics.Close())
	}
	d.auxWG.Wait()
	d.upstreams.Close()
	if d.unsample != nil {
		d.unsample()
	}
	return errors.Join(append(errs, d.controller.StopWithin(ctx))...)
}
