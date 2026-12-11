// Defaults, bounds and checks of the controller's settings.

package controller

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
)

// Defaults and bounds of the controller's settings, which the configuration
// file check applies too.
const (
	DefaultAuditWait = 2 * time.Second
	// The audit wait is taken under the controller's lock, so its maximum
	// bounds how long one mutation can hold every other one and a stop.
	MinAuditWait  = 100 * time.Millisecond
	MaxAuditWait  = 30 * time.Second
	MinAuditBytes = 4 << 10
	MinAuditFiles = 2
	MaxAuditFiles = 1000
	// History bounds: 100 revisions keep every rollback made by hand in
	// reach; 100,000 at the 64 KiB policy ceiling is 6.5 GiB of documents.
	DefaultHistory  = 1000
	MinHistory      = 100
	MaxHistory      = 100_000
	DefaultIdle     = 15 * time.Minute
	DefaultLifetime = 8 * time.Hour
	MinSession      = time.Second
	MaxSession      = 24 * time.Hour
)

// Configuration refusal causes. Each formatted refusal keeps its exact text
// and wraps the cause errors.Is reports.
var (
	ErrRequiredSetting = errors.New("database, audit_log and admin_listen are required")
	ErrAdminListen     = errors.New("admin_listen invalid")
	ErrAuditBytes      = errors.New("audit_max_bytes out of range")
	ErrAuditFiles      = errors.New("audit_max_files out of range")
	ErrSessionWindow   = errors.New("admin session window out of range")
)

// configCause keeps the operator-facing text exact while errors.Is reaches cause.
type configCause struct {
	cause error
	msg   string
}

func (e configCause) Error() string {
	return e.msg
}

func (e configCause) Unwrap() error {
	return e.cause
}

// DefaultIgnoredReads returns the reads a configuration without its own list
// does not record. The Dashboard repeats them every second on a visible page;
// recording each would write one record per second per page.
func DefaultIgnoredReads() []string {
	return []string{"/admin/status", "/admin/traffic", "/admin/events"}
}

// Check checks the settings the controller needs before it opens anything.
func (cfg Config) Check() error {
	if cfg.Database == "" || cfg.AuditLog == "" || cfg.AdminListen == "" {
		return ErrRequiredSetting
	}
	addr, err := netip.ParseAddrPort(cfg.AdminListen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return configCause{cause: ErrAdminListen, msg: "admin_listen must be a literal loopback address with a port"}
	}
	return nil
}

// applyDefaults sets the defaults of unset limits and checks every limit's
// bounds.
func (cfg *Config) applyDefaults() error {
	if cfg.AuditTimeout == 0 {
		cfg.AuditTimeout = DefaultAuditWait
	}
	if cfg.AuditMaxBytes == 0 {
		cfg.AuditMaxBytes = audit.DefaultAuditBytes
	}
	if cfg.AuditMaxFiles == 0 {
		cfg.AuditMaxFiles = audit.DefaultAuditFiles
	}
	if cfg.HistoryKeep == 0 {
		cfg.HistoryKeep = DefaultHistory
	}
	if cfg.AuditWhenFull == "" {
		cfg.AuditWhenFull = audit.FullEvict
	}
	if cfg.IgnoredReads == nil {
		cfg.IgnoredReads = DefaultIgnoredReads()
	}
	if cfg.AdminIdleTimeout == 0 {
		cfg.AdminIdleTimeout = DefaultIdle
	}
	if cfg.AdminSessionLifetime == 0 {
		cfg.AdminSessionLifetime = DefaultLifetime
	}
	if cfg.AdminSessions == 0 {
		cfg.AdminSessions = session.DefaultPerAdmin
	}
	if cfg.Modules != nil {
		snap := *cfg.Modules
		cfg.Modules = &snap
	}
	var err error
	if cfg.Limits, err = cfg.Limits.Resolve(); err != nil {
		return err
	}
	if cfg.AuditTimeout < MinAuditWait || cfg.AuditTimeout > MaxAuditWait {
		return fmt.Errorf("audit_timeout must be %s to %s", MinAuditWait, MaxAuditWait)
	}
	if cfg.AuditMaxBytes < MinAuditBytes || cfg.AuditMaxBytes > audit.MaxAuditBytes {
		return configCause{cause: ErrAuditBytes, msg: fmt.Sprintf("audit_max_bytes must be %d to %d", MinAuditBytes, audit.MaxAuditBytes)}
	}
	if cfg.AuditMaxFiles < MinAuditFiles || cfg.AuditMaxFiles > MaxAuditFiles {
		return configCause{cause: ErrAuditFiles, msg: fmt.Sprintf("audit_max_files must be %d to %d", MinAuditFiles, MaxAuditFiles)}
	}
	if cfg.HistoryKeep < MinHistory || cfg.HistoryKeep > MaxHistory {
		return fmt.Errorf("history_keep must be %d to %d", MinHistory, MaxHistory)
	}
	if cfg.AuditWhenFull != audit.FullRefuse && cfg.AuditWhenFull != audit.FullEvict {
		return fmt.Errorf("audit_when_full must be %q or %q", audit.FullRefuse, audit.FullEvict)
	}
	if cfg.AdminSessions < 1 || cfg.AdminSessions > session.MaxPerAdmin {
		return fmt.Errorf("admin_sessions must be 1 to %d", session.MaxPerAdmin)
	}
	for _, setting := range []time.Duration{cfg.AdminIdleTimeout, cfg.AdminSessionLifetime} {
		if setting < MinSession || setting > MaxSession {
			return configCause{cause: ErrSessionWindow, msg: fmt.Sprintf("admin_idle_timeout and admin_session_lifetime must be %s to %s", MinSession, MaxSession)}
		}
	}
	return nil
}
