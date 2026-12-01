// Configuration file checks and setting ranges.

package gateway

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// settingError is a refused configuration setting: err is the message
// shown to the operator, setting the name of the setting it refuses.
type settingError struct {
	setting string
	err     error
}

func (e *settingError) Error() string { return e.err.Error() }

func (e *settingError) Unwrap() error { return e.err }

// refuse names the setting err refuses.
func refuse(setting string, err error) error {
	return &settingError{setting: setting, err: err}
}

// check resolves defaults and checks every setting the controller does not
// check itself.
func (f nativeFile) check() (nativeConfig, error) {
	g, d := f.Gateway, f.Data
	cfg := nativeConfig{
		file: f,
		controller: controller.Config{
			Database:    g.Database,
			AuditLog:    g.AuditLog,
			AdminListen: g.AdminListen,
			JWT:         g.JWT,
		},
		listen: d.Listen,
	}
	if err := f.checkRequired(); err != nil {
		return nativeConfig{}, err
	}
	for _, section := range []func(*nativeConfig) error{f.checkListeners, f.checkDurations, f.checkCapacities} {
		if err := section(&cfg); err != nil {
			return nativeConfig{}, err
		}
	}
	var err error
	if cfg.controller.Limits, err = f.Limits.check(); err != nil {
		return nativeConfig{}, err
	}
	if err := f.checkUpstream(&cfg); err != nil {
		return nativeConfig{}, err
	}
	if g.AdminUI != nil {
		cfg.adminUI = *g.AdminUI
	}
	return cfg, nil
}

// checkLoopbackListen checks a metrics or health listener's address: a
// loopback address with a nonzero port, or any address when the setting's
// any flag allows it.
func checkLoopbackListen(name, listen string, all bool) error {
	address, err := netip.ParseAddrPort(listen)
	if err != nil || (!address.Addr().IsLoopback() && !all) || address.Port() == 0 {
		return refuse(name, fmt.Errorf("%s must be a loopback address with a nonzero port (any address only with %s_any)", name, name))
	}
	return nil
}

// check resolves the capacity ceilings: each omitted one takes its default,
// a written one must be 1 to its maximum.
func (s limitSettings) check() (policy.Limits, error) {
	var l policy.Limits
	for _, setting := range []struct {
		name  string
		value *int
		high  int
		into  *int
	}{
		{"policy_bytes", s.PolicyBytes, policy.MaxPolicyBytes, &l.PolicyBytes},
		{"apis", s.APIs, policy.MaxAPIs, &l.APIs},
		{"operations", s.Operations, policy.MaxOperations, &l.Operations},
		{"roles", s.Roles, policy.MaxRoles, &l.Roles},
		{"permits", s.Permits, policy.MaxPermits, &l.Permits},
		{"rate_counters", s.RateCounters, policy.MaxRateCounters, &l.RateCounters},
		{"monitor_window", s.MonitorWindow, policy.MaxWindow, &l.Window},
	} {
		if setting.value == nil {
			continue
		}
		// Zero means "default" to Resolve, so a written zero is refused here.
		if *setting.value < 1 || *setting.value > setting.high {
			name := "limits." + setting.name
			return policy.Limits{}, refuse(name, fmt.Errorf("%s must be 1 to %d", name, setting.high))
		}
		*setting.into = *setting.value
	}
	return l.Resolve()
}

// durationSetting resolves an optional duration: def when omitted, otherwise
// a Go duration string within [low, high].
func durationSetting(name string, value *string, def, low, high time.Duration) (time.Duration, error) {
	if value == nil {
		return def, nil
	}
	d, err := time.ParseDuration(*value)
	if err != nil {
		return 0, refuse(name, fmt.Errorf("%s: %q is not a duration such as \"5s\"", name, *value))
	}
	if d < low || d > high {
		return 0, refuse(name, fmt.Errorf("%s must be %s to %s", name, low, high))
	}
	return d, nil
}

// numberSetting resolves an optional integer: def when omitted, otherwise a
// value within [low, high].
func numberSetting[N int | int64](name string, value *N, def, low, high N) (N, error) {
	if value == nil {
		return def, nil
	}
	if *value < low || *value > high {
		return 0, refuse(name, fmt.Errorf("%s must be %d to %d", name, low, high))
	}
	return *value, nil
}

const ignoreReads = "gateway.audit_ignore_reads"

// ignoredReads checks gateway.audit_ignore_reads: absent takes the
// controller's default (nil), [] records every read; each entry is a
// distinct Admin API path.
func ignoredReads(value *[]string) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	paths := *value
	if len(paths) > maxIgnoredReads {
		return nil, refuse(ignoreReads, fmt.Errorf("%s lists at most %d paths", ignoreReads, maxIgnoredReads))
	}
	for i, path := range paths {
		if !strings.HasPrefix(path, "/admin/") || slices.Contains(paths[:i], path) {
			return nil, refuse(ignoreReads, errors.New(ignoreReads+" must list distinct paths beginning with /admin/"))
		}
	}
	return append([]string{}, paths...), nil
}
