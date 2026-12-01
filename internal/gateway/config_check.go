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
		return fmt.Errorf("%s must be a loopback address with a nonzero port (any address only with %s_any)", name, name)
	}
	return nil
}

// check resolves the capacity ceilings: each omitted one takes its default,
// a written one must be 1 to its maximum (policy.Limits.Resolve).
func (s limitSettings) check() (policy.Limits, error) {
	var l policy.Limits
	for _, setting := range []struct {
		name  string
		value *int
		into  *int
	}{
		{"policy_bytes", s.PolicyBytes, &l.PolicyBytes},
		{"apis", s.APIs, &l.APIs},
		{"operations", s.Operations, &l.Operations},
		{"roles", s.Roles, &l.Roles},
		{"permits", s.Permits, &l.Permits},
		{"rate_counters", s.RateCounters, &l.RateCounters},
		{"monitor_window", s.MonitorWindow, &l.Window},
	} {
		if setting.value == nil {
			continue
		}
		// Zero means "default" to Resolve, so a written zero is refused here.
		if *setting.value < 1 {
			return policy.Limits{}, fmt.Errorf("limits.%s must be at least 1", setting.name)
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
		return 0, fmt.Errorf("%s: %q is not a duration such as \"5s\"", name, *value)
	}
	if d < low || d > high {
		return 0, fmt.Errorf("%s must be %s to %s", name, low, high)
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
		return 0, fmt.Errorf("%s must be %d to %d", name, low, high)
	}
	return *value, nil
}

// ignoredReads checks gateway.audit_ignore_reads: absent takes the
// controller's default (nil), [] records every read; each entry is a
// distinct Admin API path.
func ignoredReads(value *[]string) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	paths := *value
	if len(paths) > maxIgnoredReads {
		return nil, fmt.Errorf("gateway.audit_ignore_reads lists at most %d paths", maxIgnoredReads)
	}
	for i, path := range paths {
		if !strings.HasPrefix(path, "/admin/") || slices.Contains(paths[:i], path) {
			return nil, errors.New("gateway.audit_ignore_reads must list distinct paths beginning with /admin/")
		}
	}
	return append([]string{}, paths...), nil
}
