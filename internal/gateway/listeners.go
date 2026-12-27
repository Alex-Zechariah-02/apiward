// The data plane's transport beyond plain HTTP: TLS from certificate files,
// listening on every interface, and the health endpoints served beside the
// metrics. The redirect listener is in redirect.go.

package gateway

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// certificateFiles names a certificate chain and its private key.
type certificateFiles struct {
	CertificateFile string `json:"certificate_file"`
	KeyFile         string `json:"key_file"`
}

// dataTLS is the data listener's TLS; certificate files are its only source.
type dataTLS struct {
	Files *certificateFiles `json:"files"`
}

// checkTransport checks the data listener's TLS and redirect settings.
func checkTransport(d dataSettings) error {
	if d.TLS != nil {
		f := d.TLS.Files
		if f == nil {
			return errors.New("data.tls must hold files")
		}
		if !filepath.IsAbs(f.CertificateFile) || !filepath.IsAbs(f.KeyFile) {
			return errors.New("data.tls.files.certificate_file and key_file must be absolute paths")
		}
	}
	r := d.RedirectHTTP
	if r == nil {
		return nil
	}
	if d.TLS == nil {
		return errors.New("data.redirect_http needs data.tls: it sends clients to an https origin")
	}
	addr, err := netip.ParseAddrPort(r.Listen)
	if err != nil || addr.Port() == 0 || (addr.Addr().Unmap().IsUnspecified() && !d.ListenAllInterfaces) {
		return errors.New("data.redirect_http.listen must be a literal IP address with a port (all interfaces only with data.listen_all_interfaces)")
	}
	origin, err := url.Parse(r.Origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || r.Origin != origin.String() {
		return errors.New("data.redirect_http.origin must be an https origin such as https://api.example.com, with no path")
	}
	return nil
}

// servingCertificate is the data listener's certificate. A reload replaces
// it only with a certificate that loaded and is valid; otherwise the current
// one stays and the failure is recorded.
type servingCertificate struct {
	files   certificateFiles
	current atomic.Pointer[tls.Certificate]
	logger  *slog.Logger
	mu      sync.Mutex // serialises reloads
}

func loadServing(files certificateFiles, now time.Time) (*tls.Certificate, error) {
	c, err := forward.LoadCertificate(files.CertificateFile, files.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("data.tls: %w", err)
	}
	if now.Before(c.Leaf.NotBefore) || !now.Before(c.Leaf.NotAfter) {
		return nil, errors.New("data.tls: the certificate is not valid now")
	}
	return c, nil
}

// openCertificate loads the data listener's certificate, or returns nil when
// the listener is plain HTTP.
func openCertificate(t *dataTLS, logger *slog.Logger) (*servingCertificate, error) {
	if t == nil {
		return nil, nil
	}
	c, err := loadServing(*t.Files, time.Now())
	if err != nil {
		return nil, classify(ErrConfig, err)
	}
	s := &servingCertificate{files: *t.Files, logger: logger}
	s.current.Store(c)
	return s, nil
}

// reload reads the certificate files again and records the outcome in log, in
// which the caller is a registered producer.
func (s *servingCertificate) reload(log *audit.AuditLog) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := loadServing(s.files, time.Now())
	if err != nil {
		s.logger.Error("data listener certificate not reloaded; the current one stays", "error", err)
		log.Record(audit.Event{Kind: "tls.reload_failed"})
		return
	}
	s.current.Store(c)
	s.logger.Info("data listener certificate reloaded", "expires", c.Leaf.NotAfter)
	log.Record(audit.Event{Kind: "tls.reloaded", Expires: c.Leaf.NotAfter})
}

func (s *servingCertificate) valid(now time.Time) bool {
	leaf := s.current.Load().Leaf
	return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

func (s *servingCertificate) expiresAt() (time.Time, bool) {
	if s == nil {
		return time.Time{}, false
	}
	c := s.current.Load()
	if c == nil || c.Leaf == nil {
		return time.Time{}, false
	}
	return c.Leaf.NotAfter.UTC(), true
}

// watchExpiry records tls.certificate_expiring in log at once and then daily while
// the certificate is within monitor.CertWarnDays of its expiry, until done
// closes. Each check is a producer of its own.
func (s *servingCertificate) watchExpiry(log *audit.AuditLog, done <-chan struct{}) {
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		if !log.Register() {
			return
		}
		if leaf := s.current.Load().Leaf; time.Until(leaf.NotAfter) < monitor.CertWarnDays {
			log.Record(audit.Event{Kind: "tls.certificate_expiring", Expires: leaf.NotAfter})
			s.logger.Warn("data listener certificate expires soon", "expires", leaf.NotAfter)
		}
		log.Release()
		select {
		case <-done:
			return
		case <-ticker.C:
		}
	}
}

// config is the data listener's TLS: 1.2 or later, HTTP/2 offered first
// when http2 is set, else HTTP/1.1 only, the current certificate for every
// handshake.
func (s *servingCertificate) config(http2 bool) *tls.Config {
	protocols := []string{"http/1.1"}
	if http2 {
		protocols = []string{"h2", "http/1.1"}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: protocols,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.current.Load(), nil
		},
	}
}

// closeListeners closes the listeners bound so far and returns their close
// errors; an optional one that was not configured is nil and skipped.
func closeListeners(listeners ...net.Listener) error {
	var err error
	for _, l := range listeners {
		if l != nil {
			err = errors.Join(err, l.Close())
		}
	}
	return err
}

// checkHealth runs the health command: it asks the configured metrics
// listener whether the gateway is ready and exits 0 only on 200. Container
// health checks use it, since minimal images have no HTTP client. It reads
// the configuration file alone, never the key or certificate files it names.
func checkHealth(configPath string, logger *slog.Logger) int {
	cfg, err := readNativeConfig(configPath)
	if err != nil {
		logger.Error("configuration refused", "error", err)
		return exitFailed
	}
	// 5 s: a probe of a local listener; the image's check allows 8 s. The
	// probe goes straight to the listener: no proxy, and a redirect is the
	// answer, not a place to follow.
	client := &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	probe := cfg.metricsListen
	if cfg.healthListen != "" {
		probe = cfg.healthListen
	}
	reply, err := client.Get("http://" + loopbackForm(probe) + "/readyz")
	if err != nil {
		logger.Error("not ready", "error", err)
		return exitFailed
	}
	// #nosec G104 -- the probe reads only the status, which a close error cannot change
	reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		logger.Error("not ready", "status", reply.StatusCode)
		return exitFailed
	}
	return 0
}

// printJWKS runs the jwks command: it prints the public key set of the
// identity assertion, for the file an upstream verifies assertions with. It
// reads only the configuration file and the identity key, so it works before
// the gateway first runs.
func printJWKS(configPath string, logger *slog.Logger) int {
	cfg, err := readNativeConfig(configPath)
	if err == nil {
		err = cfg.identity(cfg.file.Upstream, cfg.controller.Database)
	}
	if err == nil && cfg.unsigned {
		err = errors.New("upstream.unsigned_identity is set: no identity assertion is signed")
	}
	if err == nil {
		err = cfg.requireIdentity()
	}
	if err != nil {
		logger.Error("command refused", "command", "jwks", "error", err)
		return exitFailed
	}
	// A key set cut short by a full disk or a closed pipe must not exit 0:
	// an upstream would be configured with it.
	if _, err := fmt.Println(string(cfg.signer.JWKS())); err != nil {
		logger.Error("key set not written", "error", err)
		return exitFailed
	}
	return 0
}

// health serves GET /livez and GET /readyz beside the metrics. Their bodies
// are fixed, so they disclose nothing but the answer.
func health(metrics http.Handler, ready func() bool) http.Handler {
	answer := func(w http.ResponseWriter, ok bool) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		body := "ok\n"
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			body = "unavailable\n"
		}
		// A body that cannot be written ends the connection, as net/http
		// does for a handler that panics with ErrAbortHandler.
		if _, err := io.WriteString(w, body); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { answer(w, true) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) { answer(w, ready()) })
	mux.Handle("/", metrics)
	return mux
}

// loopbackForm is the address a local health check dials for a listener:
// the loopback address of its family when it listens on every interface.
func loopbackForm(listen string) string {
	addr := netip.MustParseAddrPort(listen) // checked with the configuration
	ip := addr.Addr().Unmap()
	switch {
	case !ip.IsUnspecified():
		return listen
	case ip.Is4():
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), addr.Port()).String()
	}
	return netip.AddrPortFrom(netip.IPv6Loopback(), addr.Port()).String()
}
