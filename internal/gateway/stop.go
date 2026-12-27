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
// what follows, a request that outlived the grace included, has one more wait of
// AuditDrainWait. It returns nil only when every step completed, and at the end
// of that wait what is still open.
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
	// Again, as the server calls it in a goroutine of its own.
	g.controller.BeginStop()
	if g.redirect != nil {
		if err := g.redirect.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("redirect listener shutdown: %w", err), g.redirect.Close())
		}
	}
	listeners, stopped := g.deployment.finish(ctx)
	return errors.Join(append(errs, listeners, stopped)...)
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
// answering 503 throughout the drain, then the controller. The Admin API is the
// last listener, so no wait but those of the listeners comes before the
// controller's bound for the rest starts. The idle upstream connections close
// once the last request had its time to end. It returns what the listeners could
// not do and the controller's result, which can still be that of a stop that goes
// on past its bound.
func (d *deployment) finish(ctx context.Context) (listeners, stopped error) {
	var errs []error
	if d.health != nil {
		if err := d.health.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("health listener shutdown: %w", err), d.health.Close())
		}
	}
	if err := d.metrics.Shutdown(ctx); err != nil {
		errs = append(errs, fmt.Errorf("metrics listener shutdown: %w", err), d.metrics.Close())
	}
	stopped = d.controller.StopWithin(ctx)
	d.auxWG.Wait()
	d.upstreams.Close()
	if d.unsample != nil {
		d.unsample()
	}
	return errors.Join(errs...), stopped
}
