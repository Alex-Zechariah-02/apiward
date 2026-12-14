// Reload verified trust material and publish it with the control receipt.

package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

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
		c.config.ReloadCertificate()
	}
	loaded, warnings, err := c.readKeys()
	if err != nil {
		c.logger.Warn("keys not reloaded", "error", err)
		c.observations.KeyReloadFailed()
		return c.rejectControl(ctx, t, reasonKeysInvalid, now)
	}
	for _, warning := range warnings {
		c.logger.Warn("keys reloaded with settings left for a restart", "warning", warning)
	}
	receipt := struct {
		Items    []pipeline.KeyInfo `json:"items"`
		Warnings []string           `json:"warnings,omitempty"`
	}{loaded.Verifier.Keys(), warnings}
	return c.finishControl(ctx, command{record: t, receipt: receipt, publish: func() {
		loaded.Verifier.AdoptUses(c.Verifier())
		c.keys.Store(&loaded)
		if c.config.Reloaded != nil {
			c.audit.Record(c.config.Reloaded())
		}
	}}, now)
}

// readKeys reads the trust, upstream network and identity key settings again
// and checks that they may replace the running ones: the issuer and audience
// unchanged, and every upstream the served generation uses still reachable.
// A reload that reads no signer keeps the current one.
func (c *Controller) readKeys() (pipeline.KeySnapshot, []string, error) {
	if c.config.ReloadKeys == nil {
		return pipeline.KeySnapshot{}, nil, errors.New("this gateway has no settings file to reload")
	}
	trust, network, signer, warnings, err := c.config.ReloadKeys()
	if err != nil {
		return pipeline.KeySnapshot{}, nil, err
	}
	if network == nil {
		return pipeline.KeySnapshot{}, nil, errors.New("the reload read no upstream network settings")
	}
	if g := c.generation(); g != nil {
		if err := g.CheckNetwork(network); err != nil {
			return pipeline.KeySnapshot{}, nil, err
		}
	}
	current := c.Keys()
	if trust.Issuer != current.Verifier.Issuer() || trust.Audience != current.Verifier.Audience() {
		return pipeline.KeySnapshot{}, nil, errors.New("the issuer and audience take effect only at a restart")
	}
	if signer == nil {
		signer = current.Signer
	}
	loaded, err := pipeline.LoadVerifier(trust)
	return pipeline.KeySnapshot{Verifier: loaded, Network: network, Signer: signer}, warnings, err
}
