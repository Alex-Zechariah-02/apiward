// The permission use kept in the database: loaded at Open, or at the first
// save after a failed load, and saved once a minute and at the stop.

package controller

import (
	"context"
	"fmt"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// loadPermitUse adds the stored permission use to what this run has seen.
func (c *Controller) loadPermitUse(ctx context.Context, st *store.DB) error {
	used, err := st.LoadPermitUse(ctx)
	if err != nil {
		return err
	}
	snap := monitor.PermitSnapshot{Since: used.Since, Requests: used.Requests, Used: make(map[[2]string]time.Time, len(used.Used))}
	for _, r := range used.Used {
		snap.Used[[2]string{r.Role, r.Operation}] = r.LastUsed
	}
	c.observations.LoadPermitUse(snap, c.clock.Now())
	c.useLoaded.Store(true)
	return nil
}

// startUseSaver starts the worker that saves the permission use once a minute.
func (c *Controller) startUseSaver() {
	stop := make(chan struct{})
	c.permitStop = stop
	c.permitWG.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := c.savePermitUse(context.Background()); err != nil {
					c.logger.Error("saving permission use", "error", err)
				}
			}
		}
	})
}

// savePermitUse saves the permission use within its own ShutdownWait, which
// a stop bound already spent does not shorten. It replaces the stored rows, so
// it first loads them when Open could not.
func (c *Controller) savePermitUse(parent context.Context) error {
	c.mu.Lock()
	st := c.store
	c.mu.Unlock()
	if st == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), ShutdownWait)
	defer cancel()
	if !c.useLoaded.Load() {
		if err := c.loadPermitUse(ctx, st); err != nil {
			return fmt.Errorf("the stored permission use is kept as it is: %w", err)
		}
	}
	now := c.clock.Now()
	snap := c.observations.PermitUseSnapshot(now)
	state := store.PermitUseState{Since: snap.Since, Requests: snap.Requests, Used: make([]store.PermitUseRow, 0, len(snap.Used))}
	for pair, at := range snap.Used {
		state.Used = append(state.Used, store.PermitUseRow{Role: pair[0], Operation: pair[1], LastUsed: at})
	}
	return st.ReplacePermitUse(ctx, state, now.Add(-monitor.UseWindowDays*24*time.Hour))
}
