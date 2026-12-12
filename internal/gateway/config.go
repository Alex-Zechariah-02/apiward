// Configuration file types and the operator settings made from them.

package gateway

import (
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/operator"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// The native gateway reads all of its settings from one strict JSON file. The
// file is checked completely before anything of the deployment is opened.

const (
	// nativeConfigVersion is the only configuration file version this gateway
	// reads.
	nativeConfigVersion = 1
	// The file is read whole before anything is opened, so its size and
	// nesting are bounded: 64 KiB and six levels hold every setting many
	// times over.
	maxConfigBytes = 64 << 10
	maxConfigDepth = 6
	// defaultMetricsListen is the metrics address when gateway.metrics_listen
	// is absent; it never depends on the environment. Loopback keeps the
	// metrics off the network unless the operator names another address.
	defaultMetricsListen = "127.0.0.1:9450"
	// maxIgnoredReads bounds gateway.audit_ignore_reads; the Admin API has
	// fewer read paths.
	maxIgnoredReads = 32
)

// Bounds of the native settings. Data-plane and upstream timeouts default to
// the legacy values; every timeout is at least a second, so no setting can
// make ordinary requests fail, and has an upper bound, so none leaves a phase
// practically unbounded.
const (
	minServerTimeout     = time.Second
	maxServerTimeout     = 10 * time.Minute
	maxShutdownDelay     = time.Minute
	maxSyncWindow        = 10 * time.Millisecond
	minUpstreamTimeout   = time.Second
	maxUpstreamTimeout   = 5 * time.Minute
	defaultHeaderBytes   = 16 << 10
	minHeaderBytes       = 8 << 10 // a token of maxTokenBytes and ordinary headers fit
	maxHeaderBytes       = 1 << 20
	defaultReadHeader    = 5 * time.Second
	defaultRead          = 10 * time.Second
	defaultWrite         = 30 * time.Second
	defaultIdleKeepAlive = 5 * time.Minute
	defaultDial          = 2 * time.Second
	defaultUpstreamWait  = 5 * time.Second
	// Upstream connection reuse: idle connections per endpoint, closed
	// after defaultIdleConn, which must stay below the upstream server's
	// own idle timeout (an upstream with a shorter one needs a lower
	// setting), and TLS sessions resumed for at most defaultSessionLife.
	// Data-plane connections: an idle TLS connection measured 20 to 42 KiB
	// of resident memory, so the default bounds them to about 43 MiB.
	defaultMaxConnections = 1024
	maxConnectionsLimit   = 65536
	maxInFlightLimit      = 65536
	// Equal to data.max_in_flight's default, so while that cap holds a
	// returned connection is never closed for lack of room: closing them
	// made the gateway redial mutual TLS hundreds of times a second.
	defaultMaxIdle     = pipeline.DefaultMaxInFlight
	defaultEjectAfter  = 5 // Envoy outlier detection's consecutive_5xx default
	maxEjectAfter      = 1000
	maxIdlePerUpstream = 1024
	defaultIdleConn    = 30 * time.Second
	defaultSessionLife = time.Hour
	minSessionLife     = time.Minute
	maxSessionLife     = 24 * time.Hour
)

// nativeFile is the configuration file as written. A setting that may be
// omitted is a pointer: omitted, it takes its default; written, it must be
// valid, so a zero or empty value is refused rather than read as "default".
type nativeFile struct {
	Version  int              `json:"version"`
	Gateway  gatewaySettings  `json:"gateway"`
	Data     dataSettings     `json:"data"`
	Upstream upstreamSettings `json:"upstream"`
	Limits   limitSettings    `json:"limits"`
}

// limitSettings raise or lower the capacity ceilings; each omitted one keeps
// its default (policy.Limits).
type limitSettings struct {
	PolicyBytes   *int `json:"policy_bytes"`
	APIs          *int `json:"apis"`
	Operations    *int `json:"operations"`
	Roles         *int `json:"roles"`
	Permits       *int `json:"permits"`
	RateCounters  *int `json:"rate_counters"`
	MonitorWindow *int `json:"monitor_window"`
}

// gatewaySettings are the controller's settings, under the names the legacy
// Caddy "gateway" app used.
type gatewaySettings struct {
	Database             string  `json:"database"`
	AuditLog             string  `json:"audit_log"`
	AdminListen          string  `json:"admin_listen"`
	MetricsListen        *string `json:"metrics_listen"`
	MetricsListenAny     bool    `json:"metrics_listen_any"`
	HealthListen         *string `json:"health_listen"`
	HealthListenAny      bool    `json:"health_listen_any"`
	AdminIdleTimeout     *string `json:"admin_idle_timeout"`
	AdminSessionLifetime *string `json:"admin_session_lifetime"`
	AdminSessions        *int    `json:"admin_sessions"`
	AuditTimeout         *string `json:"audit_timeout"`
	AuditMaxBytes        *int64  `json:"audit_max_bytes"`
	AuditMaxFiles        *int    `json:"audit_max_files"`
	AuditWhenFull        string  `json:"audit_when_full"`
	AuditSyncWindow      *string `json:"audit_sync_window"`
	AuditPrefill         *bool   `json:"audit_prefill"`
	// Where rotated files go and how the disks are kept from filling
	// (storage.go).
	AuditArchive         *string `json:"audit_archive"`
	AuditArchiveMaxBytes *int64  `json:"audit_archive_max_bytes"`
	AuditCompress        *bool   `json:"audit_compress"`
	AuditMinFreePercent  *int    `json:"audit_min_free_percent"`
	AuditReserveBytes    *int64  `json:"audit_reserve_bytes"`
	// AuditClientAddress is how the log records client addresses: "full"
	// (default), "prefix" or "hash" with AuditAddressKey.
	AuditClientAddress *string              `json:"audit_client_address"`
	AuditAddressKey    *string              `json:"audit_address_key"`
	AuditIgnoreReads   *[]string            `json:"audit_ignore_reads"`
	HistoryKeep        *int                 `json:"history_keep"`
	ShutdownGrace      *string              `json:"shutdown_grace"`
	ShutdownDelay      *string              `json:"shutdown_delay"`
	JWT                pipeline.TrustConfig `json:"jwt"`
	AdminUI            *string              `json:"admin_ui"`
}

// dataSettings are the data-plane server's settings.
type dataSettings struct {
	Listen string `json:"listen"`
	// ListenAllInterfaces allows an unspecified listen address, which binds
	// every interface: a deliberate choice, for containers and servers.
	ListenAllInterfaces bool              `json:"listen_all_interfaces"`
	TLS                 *dataTLS          `json:"tls"`
	RedirectHTTP        *redirectSettings `json:"redirect_http"`
	MaxBodyBytes        *int64            `json:"max_body_bytes"`
	MaxHeaderBytes      *int              `json:"max_header_bytes"`
	MaxConnections      *int              `json:"max_connections"`
	// MaxConnectionsPerAddress bounds one client address's open data
	// connections; 0 (the default) leaves only max_connections.
	MaxConnectionsPerAddress *int     `json:"max_connections_per_address"`
	MaxInFlight              *int64   `json:"max_in_flight"`
	HTTP2                    *bool    `json:"http2"`
	IPv6RatePrefix           *int     `json:"ipv6_rate_prefix"`
	TrustedProxies           []string `json:"trusted_proxies"`
	ReadHeaderTimeout        *string  `json:"read_header_timeout"`
	ReadTimeout              *string  `json:"read_timeout"`
	WriteTimeout             *string  `json:"write_timeout"`
	IdleTimeout              *string  `json:"idle_timeout"`
}

// upstreamSettings bound each exchange with an upstream and say which
// destinations upstreams may use: public addresses only when allowed, and
// the TLS profiles policies name.
type upstreamSettings struct {
	DialTimeout            *string                   `json:"dial_timeout"`
	ResponseHeaderTimeout  *string                   `json:"response_header_timeout"`
	ReadIdleTimeout        *string                   `json:"read_idle_timeout"`
	MaxIdlePerUpstream     *int                      `json:"max_idle_per_upstream"`
	MaxInFlightPerUpstream *int64                    `json:"max_in_flight_per_upstream"`
	EjectAfter             *int                      `json:"eject_after"`
	IdleConnTimeout        *string                   `json:"idle_conn_timeout"`
	TLSSessionLifetime     *string                   `json:"tls_session_lifetime"`
	AllowPublicAddresses   bool                      `json:"allow_public_addresses"`
	TLSProfiles            []forward.ProfileSettings `json:"tls_profiles"`
	// IdentityKey is the private key file the gateway signs an identity
	// assertion with for each forwarded request; omitted, identity.pem
	// beside the database, which apiward install creates.
	IdentityKey *string `json:"identity_key"`
	// RetiringIdentityKey is an optional second public key published in the
	// JWK Set during a key rotation, never used to sign.
	RetiringIdentityKey *string `json:"retiring_identity_key"`
	// UnsignedIdentity turns the assertion off: upstreams then receive only
	// the unsigned identity headers.
	UnsignedIdentity bool `json:"unsigned_identity"`
}

// nativeConfig is a checked configuration of the native gateway.
type nativeConfig struct {
	controller    controller.Config
	modules       *module.Registry
	listen        string
	metricsListen string
	// healthListen serves /livez and /readyz alone; empty when unset.
	healthListen string
	// limits bound enforcement: body ceiling, requests in flight, IPv6 rate
	// key prefix.
	limits pipeline.Limits
	// maxConnections bounds the data listener's open connections, and
	// perAddress one client address's (0: no per-address bound).
	maxConnections int
	perAddress     int
	// http2 allows HTTP/2 on a TLS data listener (the default).
	http2             bool
	headerLimit       int
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
	writeTimeout      time.Duration
	idleTimeout       time.Duration
	// shutdownGrace bounds a graceful stop's wait for requests in progress
	// on every listener; the audit drain keeps its own bound. shutdownDelay
	// is how long /readyz answers 503 before the listeners stop.
	shutdownGrace time.Duration
	shutdownDelay time.Duration
	upstream      forward.UpstreamTimeouts
	pool          forward.PoolSettings
	// signer signs the identity assertion for upstreams; nil sends none.
	signer *pipeline.Signer
	// reloaded holds the gateway.reloaded record of the last keys reload's
	// settings; shared by the copies of the configuration.
	reloaded *atomic.Pointer[audit.Event]
	// identityKey is the signing key's file (upstream.identity_key, else
	// identity.pem beside the database); empty when unsigned is set.
	identityKey         string
	retiringIdentityKey string
	// unsigned is upstream.unsigned_identity: no assertion, by choice.
	unsigned bool
	// tls is the data listener's TLS; nil serves plain HTTP. redirect is
	// the HTTP-to-HTTPS listener; nil when there is none.
	tls      *dataTLS
	redirect *redirectSettings
	// adminUI is an optional directory of built dashboard files, served by
	// the admin listener so the dashboard shares the Admin API's origin.
	adminUI string
	// file is the configuration as written, with references resolved; a
	// keys reload compares it with the file read again. sessionLife is
	// upstream.tls_session_lifetime, for the profiles loadFiles reads.
	file        nativeFile
	sessionLife time.Duration
	// source is the file the settings came from; empty for a document
	// decoded without one.
	source settingsSource
}

// WithModules returns the settings with modules as the module set; the zero
// value is unchanged.
func (s Settings) WithModules(modules *module.Registry) Settings {
	if s.native == nil {
		return Settings{}
	}
	cfg := *s.native
	if modules != nil {
		snapshot := *modules
		modules = &snapshot
	}
	cfg.modules = modules
	cfg.controller.Modules = modules
	return Settings{native: &cfg}
}

// operatorConfig is what the operator commands need of the settings: the
// controller's and the identity key install creates.
func operatorConfig(cfg nativeConfig) operator.Config {
	c := cfg.controller
	keys := make([]string, len(c.JWT.Keys))
	for i, key := range c.JWT.Keys {
		keys[i] = key.PublicKeyFile
	}
	return operator.Config{Database: c.Database, AuditLog: c.AuditLog, AuditMaxBytes: c.AuditMaxBytes,
		AuditMaxFiles: c.AuditMaxFiles, AuditOutcomeWindow: c.AuditOutcomeWindow, AuditArchive: c.AuditStorage.Archive,
		AuditWhenFull: c.AuditWhenFull, AuditAppend: c.AuditAppend,
		AuditTimeout: c.AuditTimeout, KeyFiles: keys,
		IdentityKey: cfg.identityKey, Signer: cfg.checkpointSigner}
}
