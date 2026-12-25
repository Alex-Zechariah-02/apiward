// The sections of a configuration file's check, in the order check runs
// them: required settings and absolute paths, listeners, durations,
// capacities and audit settings, and the upstream settings.

package gateway

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
)

// checkRequired checks the settings every file names and the paths that
// must be absolute.
func (f nativeFile) checkRequired() error {
	g, d, u := f.Gateway, f.Data, f.Upstream
	for _, required := range []struct{ name, value string }{
		{"gateway.database", g.Database},
		{"gateway.audit_log", g.AuditLog},
		{"gateway.admin_listen", g.AdminListen},
		{"gateway.jwt.issuer", g.JWT.Issuer},
		{"gateway.jwt.audience", g.JWT.Audience},
		{"data.listen", d.Listen},
	} {
		if required.value == "" {
			return refuseCause(required.name, errRequired, fmt.Errorf("%s is required", required.name))
		}
	}
	if len(g.JWT.Keys) == 0 || len(g.JWT.Keys) > pipeline.MaxKeys {
		return refuseCause("gateway.jwt.keys", errRange, fmt.Errorf("gateway.jwt.keys must contain 1 to %d keys", pipeline.MaxKeys))
	}
	for i, key := range g.JWT.Keys {
		if key.PublicKeyFile == "" || !filepath.IsAbs(key.PublicKeyFile) {
			name := fmt.Sprintf("gateway.jwt.keys[%d].public_key_file", i)
			return refuseCause(name, errRelativePath, fmt.Errorf("%s must be an absolute path", name))
		}
	}
	// A relative path would depend on the directory the gateway is started
	// in.
	for _, file := range []struct {
		name  string
		value *string
	}{
		{"gateway.database", &g.Database},
		{"gateway.audit_log", &g.AuditLog},
		{"gateway.admin_ui", g.AdminUI},
		{"upstream.identity_key", u.IdentityKey},
		{"upstream.retiring_identity_key", u.RetiringIdentityKey},
	} {
		if file.value != nil && !filepath.IsAbs(*file.value) {
			return refuseCause(file.name, errRelativePath, fmt.Errorf("%s must be an absolute path", file.name))
		}
	}
	return nil
}

// checkListeners checks the data, metrics and health listeners and sets
// them, with the data listener's transport, in cfg.
func (f nativeFile) checkListeners(cfg *nativeConfig) error {
	g, d := f.Gateway, f.Data
	if err := checkDataListen(d.Listen, d.ListenAllInterfaces); err != nil {
		return err
	}
	metrics := defaultMetricsListen
	if g.MetricsListen != nil {
		metrics = *g.MetricsListen
	}
	if err := checkLoopbackListen("gateway.metrics_listen", metrics, g.MetricsListenAny); err != nil {
		return err
	}
	cfg.metricsListen = metrics
	if g.HealthListen != nil {
		if err := checkLoopbackListen("gateway.health_listen", *g.HealthListen, g.HealthListenAny); err != nil {
			return err
		}
		cfg.healthListen = *g.HealthListen
	}
	if err := checkTransport(d); err != nil {
		return err
	}
	if err := checkDistinct(d, g.AdminListen, metrics, cfg.healthListen); err != nil {
		return err
	}
	cfg.tls, cfg.redirect = d.TLS, d.RedirectHTTP
	cfg.http2 = d.HTTP2 == nil || *d.HTTP2

	return nil
}

// checkDurations resolves every duration setting into cfg and the windows
// derived from them.
func (f nativeFile) checkDurations(cfg *nativeConfig) error {
	g, d, u := f.Gateway, f.Data, f.Upstream
	durations := []struct {
		name      string
		value     *string
		def       time.Duration
		low, high time.Duration
		into      *time.Duration
	}{
		{"gateway.admin_idle_timeout", g.AdminIdleTimeout, controller.DefaultIdle, controller.MinSession, controller.MaxSession, &cfg.controller.AdminIdleTimeout},
		{"gateway.admin_session_lifetime", g.AdminSessionLifetime, controller.DefaultLifetime, controller.MinSession, controller.MaxSession, &cfg.controller.AdminSessionLifetime},
		{"gateway.audit_timeout", g.AuditTimeout, controller.DefaultAuditWait, controller.MinAuditWait, controller.MaxAuditWait, &cfg.controller.AuditTimeout},
		{"gateway.audit_sync_window", g.AuditSyncWindow, 0, 0, maxSyncWindow, &cfg.controller.AuditSyncWindow},
		{"gateway.shutdown_grace", g.ShutdownGrace, controller.ShutdownWait, minServerTimeout, maxServerTimeout, &cfg.shutdownGrace},
		{"gateway.shutdown_delay", g.ShutdownDelay, 0, 0, maxShutdownDelay, &cfg.shutdownDelay},
		{"data.read_header_timeout", d.ReadHeaderTimeout, defaultReadHeader, minServerTimeout, maxServerTimeout, &cfg.readHeaderTimeout},
		{"data.read_timeout", d.ReadTimeout, defaultRead, minServerTimeout, maxServerTimeout, &cfg.readTimeout},
		{"data.write_timeout", d.WriteTimeout, defaultWrite, minServerTimeout, maxServerTimeout, &cfg.writeTimeout},
		{"data.idle_timeout", d.IdleTimeout, defaultKeepAlive, minServerTimeout, maxServerTimeout, &cfg.idleTimeout},
		{"upstream.dial_timeout", u.DialTimeout, defaultDial, minUpstreamTimeout, maxUpstreamTimeout, &cfg.upstream.Dial},
		{"upstream.response_header_timeout", u.ResponseHeaderTimeout, defaultUpstreamWait, minUpstreamTimeout, maxUpstreamTimeout, &cfg.upstream.ResponseHeader},
		{"upstream.read_idle_timeout", u.ReadIdleTimeout, defaultUpstreamWait, minUpstreamTimeout, maxUpstreamTimeout, &cfg.upstream.ReadIdle},
		{"upstream.idle_conn_timeout", u.IdleConnTimeout, defaultIdleConn, minUpstreamTimeout, maxUpstreamTimeout, &cfg.pool.IdleTimeout},
		{"upstream.tls_session_lifetime", u.TLSSessionLifetime, defaultSessionLife, minSessionLife, maxSessionLife, &cfg.sessionLife},
	}
	var err error
	for _, s := range durations {
		if *s.into, err = durationSetting(s.name, s.value, s.def, s.low, s.high); err != nil {
			return err
		}
	}
	// The header must arrive within the time allowed for the whole request.
	if cfg.readHeaderTimeout > cfg.readTimeout {
		return refuseCause("data.read_header_timeout", errTimeoutOrder, errors.New("data.read_header_timeout must not exceed data.read_timeout"))
	}
	// The longest a request can live, which is the window the log reconciles
	// after an unclean stop: the server's write limit ends a request at its next
	// write, so a wait on the upstream that began before the limit still ends
	// by its own bounds.
	cfg.controller.AuditOutcomeWindow = cfg.readHeaderTimeout + cfg.writeTimeout + cfg.upstream.Longest()
	cfg.limits.ModuleTimeout = cfg.writeTimeout

	return nil
}

// checkCapacities resolves the audit, session, history, body, in-flight,
// connection and header settings into cfg.
func (f nativeFile) checkCapacities(cfg *nativeConfig) error {
	g, d := f.Gateway, f.Data
	var err error
	if cfg.controller.AuditMaxBytes, err = numberSetting("gateway.audit_max_bytes", g.AuditMaxBytes, audit.DefaultAuditBytes, controller.MinAuditBytes, audit.MaxAuditBytes); err != nil {
		return err
	}
	if cfg.controller.AuditMaxFiles, err = numberSetting("gateway.audit_max_files", g.AuditMaxFiles, audit.DefaultAuditFiles, controller.MinAuditFiles, controller.MaxAuditFiles); err != nil {
		return err
	}
	if cfg.controller.AdminSessions, err = numberSetting("gateway.admin_sessions", g.AdminSessions, session.DefaultPerAdmin, 1, session.MaxPerAdmin); err != nil {
		return err
	}
	if cfg.controller.HistoryKeep, err = numberSetting("gateway.history_keep", g.HistoryKeep, controller.DefaultHistory, controller.MinHistory, controller.MaxHistory); err != nil {
		return err
	}
	if cfg.limits.MaxBodyBytes, err = numberSetting("data.max_body_bytes", d.MaxBodyBytes, pipeline.DefaultMaxBody, 1, policy.MaxBodyLimit); err != nil {
		return err
	}
	if cfg.limits.MaxInFlight, err = numberSetting("data.max_in_flight", d.MaxInFlight, pipeline.DefaultInFlight, 1, maxInFlight); err != nil {
		return err
	}
	cfg.controller.AuditQueue = audit.QueueSize(cfg.limits.MaxInFlight)
	cfg.controller.AuditWhenFull = g.AuditWhenFull
	cfg.controller.Profiling = g.AdminProfiling
	cfg.controller.AuditAppend = g.AuditPrefill != nil && !*g.AuditPrefill
	if cfg.controller.AuditStorage, err = auditStorage(g); err != nil {
		return err
	}
	if cfg.controller.AuditPrivacy, err = auditPrivacy(g.AuditClientAddress, g.AuditAddressKey); err != nil {
		return err
	}
	if cfg.controller.IgnoredReads, err = ignoredReads(g.AuditIgnoreReads); err != nil {
		return err
	}
	if cfg.limits.IPv6RatePrefix, err = numberSetting("data.ipv6_rate_prefix", d.IPv6RatePrefix, pipeline.DefaultIPv6Prefix, pipeline.MinIPv6Prefix, pipeline.MaxIPv6Prefix); err != nil {
		return err
	}
	if cfg.limits.TrustedProxies, err = pipeline.ParseProxies(d.TrustedProxies); err != nil {
		return refuse("data.trusted_proxies", fmt.Errorf("data.trusted_proxies: %w", err))
	}
	if cfg.maxConnections, err = numberSetting("data.max_connections", d.MaxConnections, defaultMaxConnections, 16, maxConnectionsLimit); err != nil {
		return err
	}
	if cfg.perAddress, err = numberSetting("data.max_connections_per_address", d.MaxPerAddress, 0, 0, cfg.maxConnections); err != nil {
		return err
	}
	if cfg.headerLimit, err = numberSetting("data.max_header_bytes", d.MaxHeaderBytes, defaultHeaderBytes, minHeaderBytes, maxHeaderBytes); err != nil {
		return err
	}

	return nil
}

// checkUpstream resolves the upstream pool settings into cfg and refuses
// identity settings that exclude each other.
func (f nativeFile) checkUpstream(cfg *nativeConfig) error {
	u := f.Upstream
	var err error
	if cfg.pool.EjectAfter, err = numberSetting("upstream.eject_after", u.EjectAfter, defaultEjectAfter, 0, maxEjectAfter); err != nil {
		return err
	}
	if cfg.pool.MaxIdle, err = numberSetting("upstream.max_idle_per_upstream", u.IdlePerUpstream, defaultMaxIdle, 0, maxIdleConns); err != nil {
		return err
	}
	perUpstream := pipeline.DefaultPerUpstream(cfg.limits.MaxInFlight)
	if cfg.limits.MaxPerUpstream, err = numberSetting("upstream.max_in_flight_per_upstream", u.MaxPerUpstream, perUpstream, 1, cfg.limits.MaxInFlight); err != nil {
		return err
	}
	if u.UnsignedIdentity && u.IdentityKey != nil {
		return refuseCause("upstream.identity_key", errMutuallyExclusive, errors.New("upstream.identity_key and upstream.unsigned_identity exclude each other"))
	}
	if u.UnsignedIdentity && u.RetiringIdentityKey != nil {
		return refuseCause("upstream.retiring_identity_key", errMutuallyExclusive, errors.New("upstream.retiring_identity_key and upstream.unsigned_identity exclude each other"))
	}

	return nil
}
