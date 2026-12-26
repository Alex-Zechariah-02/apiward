// Protected admission states and the Admission observation.

package controller

import "github.com/Alex-Zechariah-02/apiward/internal/store"

const (
	// AdmissionReady is the state of a published, unexpired generation with a working audit log.
	AdmissionReady = "ready"
	// AdmissionUnavailable is the state of admission without usable authority.
	AdmissionUnavailable = "unavailable"
	// AdmissionExpired is the state of a published generation past its deadline.
	AdmissionExpired = "generation_expired"
	// AdmissionAuditFailed is the state of an audit log that cannot accept acknowledgements.
	AdmissionAuditFailed = "audit_failed"
)

// Admission reports whether protected admission can run at this moment:
// "ready" when a published generation is unexpired and the audit log accepts
// acknowledgements, otherwise why it cannot (the stop, the deployment mode,
// "unavailable", "generation_expired" or "audit_failed"). A ready gateway may
// still refuse every request its policy denies, and the next request may
// still fail; this is an observation, not a promise.
func (c *Controller) Admission() string { return c.admission(c.served.Load()) }

func (c *Controller) admission(snapshot *served) string {
	if snapshot == nil {
		return AdmissionUnavailable
	}
	switch snapshot.state {
	case store.ModeNormal:
	case store.ModeBootstrap, store.ModeRecovery, stateStopping, stateStopped:
		return snapshot.state
	default:
		return AdmissionUnavailable
	}
	g := snapshot.generation
	switch {
	case g == nil:
		return AdmissionUnavailable
	case g.Lapsed(c.clock):
		return AdmissionExpired
	case c.audit.Failed():
		return AdmissionAuditFailed
	}
	return AdmissionReady
}

// Admissions returns every value Admission can return.
func Admissions() []string {
	return []string{
		AdmissionReady,
		AdmissionUnavailable,
		AdmissionExpired,
		AdmissionAuditFailed,
		store.ModeBootstrap,
		store.ModeRecovery,
		stateStopping,
		stateStopped,
	}
}
