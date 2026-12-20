// Stored override records and the store's own path check.

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A temporary override changes one control of one operation of the active
// base policy until it expires or is revoked. It never rewrites a stored
// revision: the effective policy is the active base with every active
// override applied, compiled into one generation.
//
// Only these changes exist. An exception grants a role an operation it is not
// permitted, or raises an operation's rate count; a containment removes a
// role's permit, lowers a rate count, or denies an operation outright.
// Authentication, the token profile, body and header validation, the audit
// record, routes and destinations cannot be overridden, so no override can
// weaken them.
const (
	OverrideException   = "exception"
	OverrideContainment = "containment"

	ControlPermit    = policy.ControlPermit
	ControlRate      = policy.ControlRate
	ControlOperation = policy.ControlOperation

	// An override must expire within this many seconds of its creation. The
	// upper bound limits how long a temporary change can stay in force
	// without becoming a confirmed policy change.
	MinOverrideSeconds = 1
	MaxOverrideSeconds = 24 * 60 * 60

	// MaxActiveOverrides bounds the work of compiling an effective policy.
	MaxActiveOverrides = 64
)

// Override states. Only active overrides are applied; the others are final.
// Quarantined marks an override found active in a restored historical
// database, which never regains authority.
const (
	OverrideActive      = "active"
	OverrideRevoked     = "revoked"
	OverrideExpired     = "expired"
	OverrideQuarantined = "quarantined"
)

// OverrideTypes returns the override types in the order the constants declare
// them.
func OverrideTypes() []string {
	return []string{OverrideException, OverrideContainment}
}

// OverrideControls returns the controls an override may change in the order
// the constants declare them.
func OverrideControls() []string {
	return []string{ControlPermit, ControlRate, ControlOperation}
}

// OverrideStates returns the override statuses in the order the constants
// declare them.
func OverrideStates() []string {
	return []string{OverrideActive, OverrideRevoked, OverrideExpired, OverrideQuarantined}
}

// Override is one stored temporary override and its lifecycle.
type Override struct {
	ID         int64      `json:"id"`
	Type       string     `json:"type"`
	Control    string     `json:"control"`
	Operation  string     `json:"operation"`
	Role       string     `json:"role,omitempty"`
	Count      int64      `json:"count,omitempty"`
	Target     string     `json:"target"`
	Base       int64      `json:"base_revision"` // active base when it was created
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	Actor      string     `json:"actor"`
	Creation   string     `json:"creation"`
	Status     string     `json:"status"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	ResolvedBy string     `json:"resolved_by,omitempty"`
	Resolution string     `json:"resolution,omitempty"`
}

// Dependencies lists the control targets an override relies on: its own, the
// operation it applies to and, for a permit, the role. A candidate that
// changes any of them would change or invalidate the override.
func (o Override) Dependencies() []string {
	targets := []string{o.Target, policy.Target(ControlOperation, o.Operation)}
	if o.Control == ControlPermit {
		targets = append(targets, policy.Target(policy.ControlRole, o.Role))
	}
	return targets
}

// ReadOnlyPath refuses a read-only input (settings, key or certificate)
// that is not a regular file once any link is followed: a Kubernetes
// ConfigMap or Secret is mounted as links into its ..data directory. A
// missing file passes, as with RegularPath.
func ReadOnlyPath(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s must name a regular file, not a device or directory", path)
	}
	return nil
}

// RegularPath refuses devices, directories and links at a file boundary:
// the gateway's writable state (database, audit log, lock) never follows a
// link.
// Deployment directories must be controlled by the local operator; these
// checks do not defend against an actor who can replace their ancestors.
func RegularPath(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file, not a link, device or directory", path)
	}
	return nil
}
