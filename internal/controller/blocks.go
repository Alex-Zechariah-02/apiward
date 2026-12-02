// Changes to trust and containment published without a policy change:
// blocked accounts, blocked addresses and reloaded keys, each with its
// receipt.

package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func controlError(code string) json.RawMessage {
	body, _ := json.Marshal(map[string]string{"error": code})
	return body
}

// replayControl uses the existing actor-scoped transition identity and digest;
// its successful body is the original response, even after later mutations.
// The caller holds c.mu.
func (c *Controller) replayControl(ctx context.Context, t store.TransitionRecord) (json.RawMessage, int, bool) {
	if !c.ready() {
		c.unavailableOutcome(t.ID, t.Actor)
		return controlError("gateway_unavailable"), http.StatusServiceUnavailable, true
	}
	outcome, status, done := c.replay(ctx, t)
	if !done {
		return nil, 0, false
	}
	if status != http.StatusOK {
		return controlError(strings.ToLower(outcome.Reason)), status, true
	}
	body, err := c.store.ControlResult(ctx, t.ID)
	if err != nil {
		c.storeFailure(t.ID, err)
		return controlError("gateway_unavailable"), http.StatusServiceUnavailable, true
	}
	return body, status, true
}

func (c *Controller) rejectControl(ctx context.Context, t store.TransitionRecord, reason string, now time.Time) (json.RawMessage, int) {
	outcome, status := c.reject(ctx, t, reason, "", now)
	return controlError(strings.ToLower(outcome.Reason)), status
}

// command is one control change: its transition, the receipt it answers
// with, the store change it commits (nil: none) and the publication that puts
// it in force.
type command struct {
	record  store.TransitionRecord
	receipt any
	change  func(*sql.Tx) error
	publish func()
}

// finishControl follows the same durable intent, commit, publication and audit
// sequence as policy mutations. A lost acknowledgement is retried by identity;
// it never re-applies a block or re-reads keys as a hidden retry.
func (c *Controller) finishControl(ctx context.Context, cmd command, now time.Time) (json.RawMessage, int) {
	t := cmd.record
	body, err := json.Marshal(cmd.receipt)
	if err != nil {
		return controlError("gateway_unavailable"), http.StatusServiceUnavailable
	}
	if err := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Actor: t.Actor}); err != nil {
		return controlError("gateway_unavailable"), http.StatusServiceUnavailable
	}
	fault.CrashPoint("before-commit")
	if err := c.store.CommitControl(ctx, t, body, cmd.change, now); err != nil {
		c.commitFailure(ctx, t.ID, err)
		return controlError("gateway_unavailable"), http.StatusServiceUnavailable
	}
	fault.CrashPoint("after-commit")
	cmd.publish()
	fault.CrashPoint("after-swap")
	if err := c.store.MarkPublished(ctx, t.ID, "publisher", now); err != nil {
		c.logger.Error("recording control publication receipt", "error", err)
	}
	fault.CrashPoint("after-receipt")
	// A gateway changed only by control changes commits no revision, so
	// revision pruning alone would never bound its history.
	if err := c.store.PruneControls(ctx, c.config.HistoryKeep); err != nil {
		c.logger.Error("pruning control history", "error", err)
	}
	outcome, status := c.finish(ctx, Outcome{Transition: t.ID, Outcome: store.OutcomeCommitted}, audit.Event{Kind: t.Kind, Transition: t.ID, Actor: t.Actor, Target: t.Target})
	if status != http.StatusOK {
		// The change is committed and in force; only its outcome event is
		// missing, which "gateway_unavailable" would deny.
		return controlError(strings.ToLower(outcome.Reason)), status
	}
	return body, status
}

func (c *Controller) reloadKeys(ctx context.Context, t store.TransitionRecord) (json.RawMessage, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if body, status, done := c.replayControl(ctx, t); done {
		return body, status
	}
	now := compile.TrustedNow()
	if c.config.ReloadCertificate != nil {
		c.config.ReloadCertificate()
	}
	loaded, network, signer, warnings, err := c.readKeys()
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
	}{loaded.Keys(), warnings}
	return c.finishControl(ctx, command{record: t, receipt: receipt, publish: func() {
		loaded.AdoptUses(c.verifier.Load())
		c.verifier.Store(loaded)
		c.network.Store(network)
		if signer != nil {
			c.signer.Store(signer)
		}
		if c.config.Reloaded != nil {
			c.audit.Record(c.config.Reloaded())
		}
	}}, now)
}

// readKeys reads the trust, upstream network and identity key settings again
// and checks that they may replace the running ones: the issuer and audience
// unchanged, and every upstream the served generation uses still reachable.
func (c *Controller) readKeys() (*pipeline.Verifier, *forward.Network, *pipeline.Signer, []string, error) {
	if c.config.ReloadKeys == nil {
		return nil, nil, nil, nil, errors.New("this gateway has no settings file to reload")
	}
	trust, network, signer, warnings, err := c.config.ReloadKeys()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if g := c.current.Load(); g != nil {
		if err := g.CheckNetwork(network); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	current := c.verifier.Load()
	if trust.Issuer != current.Issuer() || trust.Audience != current.Audience() {
		return nil, nil, nil, nil, errors.New("the issuer and audience take effect only at a restart")
	}
	loaded, err := pipeline.LoadVerifier(trust)
	return loaded, network, signer, warnings, err
}

func (c *Controller) changeBlock(ctx context.Context, t store.TransitionRecord, reason string) (json.RawMessage, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if body, status, done := c.replayControl(ctx, t); done {
		return body, status
	}
	now := compile.TrustedNow().UTC().Truncate(time.Millisecond)
	current := c.blocked.Load()
	if current == nil {
		return controlError("gateway_unavailable"), http.StatusServiceUnavailable
	}
	previous, found := current.Find(t.Target)
	var next store.BlockedAccounts
	cmd := command{record: t}
	if t.Kind == store.KindAccountBlock {
		if !found && current.Len() >= store.MaxBlockedAccounts {
			return c.rejectControl(ctx, t, reasonLimitExceeded, now)
		}
		entry := store.BlockedAccount{Subject: t.Target, Reason: reason, BlockedBy: t.Actor, BlockedAt: now}
		if found && previous.Reason == reason {
			entry = previous
		}
		next = current.With(entry)
		cmd.receipt = entry
		cmd.change = func(tx *sql.Tx) error { return store.SaveBlockedAccount(ctx, tx, entry) }
	} else {
		if !found {
			return c.rejectControl(ctx, t, reasonNotFound, now)
		}
		next = current.Without(t.Target)
		cmd.receipt = map[string]any{"subject": t.Target, "unblocked": true}
		cmd.change = func(tx *sql.Tx) error { return store.DeleteBlockedAccount(ctx, tx, t.Target) }
	}
	cmd.publish = func() { c.blocked.Store(&next) }
	return c.finishControl(ctx, cmd, now)
}

// changeAddress blocks or unblocks one range. Expired entries are dropped
// from the list and the store by the same write; an expired entry is not
// found. Blocking again with the same reason and expiry keeps the entry.
func (c *Controller) changeAddress(ctx context.Context, t store.TransitionRecord, entry store.BlockedAddress) (json.RawMessage, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if body, status, done := c.replayControl(ctx, t); done {
		return body, status
	}
	now := compile.TrustedNow().UTC().Truncate(time.Millisecond)
	current := c.addresses.Load()
	if current == nil {
		return controlError("gateway_unavailable"), http.StatusServiceUnavailable
	}
	next := maps.Clone(current.list)
	maps.DeleteFunc(next, func(_ string, e store.BlockedAddress) bool { return !e.Active(now) })
	previous, found := next[entry.Range]
	cmd := command{record: t}
	if t.Kind == store.KindAddressBlock {
		if !expiryAhead(entry, now) {
			body, _ := json.Marshal(map[string]string{"error": "bad_request", "field": "expires_at"})
			return body, http.StatusBadRequest
		}
		if !found && len(next) >= store.MaxBlockedAddresses {
			return c.rejectControl(ctx, t, reasonLimitExceeded, now)
		}
		entry.BlockedBy, entry.BlockedAt = t.Actor, now
		if found && previous.Reason == entry.Reason && sameExpiry(previous.ExpiresAt, entry.ExpiresAt) {
			entry = previous
		}
		next[entry.Range] = entry
		cmd.receipt = entry
		cmd.change = func(tx *sql.Tx) error { return store.SaveBlockedAddress(ctx, tx, entry, now) }
	} else {
		if !found {
			return c.rejectControl(ctx, t, reasonNotFound, now)
		}
		delete(next, entry.Range)
		cmd.receipt = map[string]any{"range": entry.Range, "unblocked": true}
		cmd.change = func(tx *sql.Tx) error { return store.DeleteBlockedAddress(ctx, tx, entry.Range, now) }
	}
	cmd.publish = func() { c.publishAddresses(next) }
	return c.finishControl(ctx, cmd, now)
}

// expiryAhead reports whether entry has no expiry or one a minute to 30 days
// after now: a timed block is never already over and lapses within a month.
func expiryAhead(entry store.BlockedAddress, now time.Time) bool {
	if entry.ExpiresAt == nil {
		return true
	}
	ahead := entry.ExpiresAt.Sub(now)
	return ahead >= store.MinAddressExpiry && ahead <= store.MaxAddressExpiry
}

// sameExpiry reports whether two optional expiries are both absent or name
// the same instant, whatever their time zones.
func sameExpiry(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// Block adds t's subject to the blocked accounts, or keeps an entry with the
// same reason, and records t's receipt. Each method here sets t's kind
// itself, so a caller cannot run one change under another's name.
func (c *Controller) Block(ctx context.Context, t store.TransitionRecord, reason string) (json.RawMessage, int) {
	t.Kind = store.KindAccountBlock
	return c.changeBlock(ctx, t, reason)
}

// Unblock removes t's subject from the blocked accounts.
func (c *Controller) Unblock(ctx context.Context, t store.TransitionRecord) (json.RawMessage, int) {
	t.Kind = store.KindAccountUnblock
	return c.changeBlock(ctx, t, "")
}

// BlockAddress adds entry's range to the blocked address list.
func (c *Controller) BlockAddress(ctx context.Context, t store.TransitionRecord, entry store.BlockedAddress) (json.RawMessage, int) {
	t.Kind = store.KindAddressBlock
	return c.changeAddress(ctx, t, entry)
}

// UnblockAddress removes entry's range from the blocked address list.
func (c *Controller) UnblockAddress(ctx context.Context, t store.TransitionRecord, entry store.BlockedAddress) (json.RawMessage, int) {
	t.Kind = store.KindAddressUnblock
	return c.changeAddress(ctx, t, entry)
}

// ReloadKeys reads the verification keys again and publishes them when the
// issuer and audience are unchanged.
func (c *Controller) ReloadKeys(ctx context.Context, t store.TransitionRecord) (json.RawMessage, int) {
	t.Kind = store.KindReload
	return c.reloadKeys(ctx, t)
}
