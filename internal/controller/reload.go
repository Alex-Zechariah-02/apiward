// Reload verified trust material and publish it with the control receipt.

package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Reload is what a reload of the startup configuration read.
type Reload struct {
	Trust   pipeline.TrustConfig
	Network *forward.Network
	// Signer is nil when the reload read none: the current one stays.
	Signer *pipeline.Signer
	// Warnings name the changed settings left for a restart.
	Warnings []string
	// Record is written to the audit log once the reload is applied.
	Record audit.Event
}

// ReloadKeys reads the verification keys again and publishes them when the
// issuer and audience are unchanged.
func (c *Controller) ReloadKeys(ctx context.Context, t store.TransitionRecord) (json.RawMessage, int) {
	t.Kind = store.KindReload
	return c.reloadKeys(ctx, t)
}

func (c *Controller) reloadKeys(ctx context.Context, t store.TransitionRecord) (json.RawMessage, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if body, status, done := c.replayControl(ctx, t); done {
		return body, status
	}
	now := c.clock.Now()
	if c.config.ReloadCertificate != nil {
		c.config.ReloadCertificate(c.audit)
	}
	loaded, read, err := c.readKeys()
	if err != nil {
		c.logger.Warn("keys not reloaded", "error", err)
		c.observations.KeyReloadFailed()
		return c.rejectControl(ctx, t, reasonKeysInvalid, now)
	}
	for _, warning := range read.Warnings {
		c.logger.Warn("keys reloaded with settings left for a restart", "warning", warning)
	}
	receipt := struct {
		Items    []pipeline.KeyInfo `json:"items"`
		Warnings []string           `json:"warnings,omitempty"`
	}{loaded.Verifier.Keys(), read.Warnings}
	return c.finishControl(ctx, command{record: t, receipt: receipt, publish: func() {
		loaded.Verifier.AdoptUses(c.Verifier())
		c.keys.Store(&loaded)
		c.audit.Record(read.Record)
	}}, now)
}

// readKeys reads the trust, upstream network and identity key settings again
// and checks that they may replace the running ones: the issuer and audience
// unchanged, and every upstream the served generation uses still reachable.
// A reload that reads no signer keeps the current one.
func (c *Controller) readKeys() (pipeline.KeySnapshot, Reload, error) {
	if c.config.ReloadKeys == nil {
		return pipeline.KeySnapshot{}, Reload{}, errors.New("this gateway has no settings file to reload")
	}
	read, err := c.config.ReloadKeys()
	if err != nil {
		return pipeline.KeySnapshot{}, Reload{}, err
	}
	if read.Network == nil {
		return pipeline.KeySnapshot{}, Reload{}, errors.New("the reload read no upstream network settings")
	}
	if g := c.generation(); g != nil {
		if err := g.CheckNetwork(read.Network); err != nil {
			return pipeline.KeySnapshot{}, Reload{}, err
		}
	}
	current := c.Keys()
	if read.Trust.Issuer != current.Verifier.Issuer() || read.Trust.Audience != current.Verifier.Audience() {
		return pipeline.KeySnapshot{}, Reload{}, errors.New("the issuer and audience take effect only at a restart")
	}
	signer := read.Signer
	if signer == nil {
		signer = current.Signer
	}
	loaded, err := pipeline.LoadVerifier(read.Trust)
	return pipeline.KeySnapshot{Verifier: loaded, Network: read.Network, Signer: signer}, read, err
}
