// The Admin API listener, which the controller starts and stops under its lock.

package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/connections"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// AdminWriteTimeout is how long the Admin API may take to answer: an answer
// written later is cut off, so a state-changing request ends by then too.
const AdminWriteTimeout = 30 * time.Second

// ErrAdminShutdown marks an admin listener shutdown that did not finish.
var ErrAdminShutdown = errors.New("admin listener shutdown")

// startAdmin serves handler, the Admin API, on its loopback listener, which is
// separate from the data plane, so client traffic can never reach it. The
// caller holds c.mu.
func (c *Controller) startAdmin(handler http.Handler) error {
	listener, err := net.Listen("tcp", c.config.AdminListen)
	if err != nil {
		return err
	}
	listener = connections.Cap(listener, connections.Auxiliary, c.observations.Refuser(monitor.ListenerAdmin))
	// A loopback client sends a request in milliseconds; the read bounds
	// only stop a stalled client from holding one of the few connections.
	admin := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      AdminWriteTimeout,
	}
	if !c.adoptAdmin(admin) {
		return errors.Join(ErrStopped, listener.Close())
	}
	c.adminWG.Go(func() {
		if err := connections.Serve(admin, listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			c.logger.Error("admin listener stopped", "error", err)
		}
	})
	return nil
}

// stopAdmin stops a started Admin API server (nil: none was started). It
// waits until ctx is done for requests in progress; if any remain, it closes
// their connections and reports the incomplete shutdown.
func stopAdmin(ctx context.Context, admin *http.Server) error {
	if admin == nil {
		return nil
	}
	if err := admin.Shutdown(ctx); err != nil {
		return errors.Join(fmt.Errorf("%w: %w", ErrAdminShutdown, err), admin.Close())
	}
	return nil
}
