// TLS session resumption to https upstreams: within the lifetime, after it,
// and after a reload, with the caches' clock moved instead of real waits.

package forward

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// age moves every session cache's clock of n forward by d, so a test does
// not depend on how finely the clock resolves the time between connections.
func age(n *Network, d time.Duration) {
	for _, cache := range n.sessions {
		cache.mu.Lock()
		cache.clock = shifted{cache.clock, d}
		cache.mu.Unlock()
	}
}

// shifted is a clock d ahead of base.
type shifted struct {
	base clock
	d    time.Duration
}

func (s shifted) Now() time.Time { return s.base.Now().Add(s.d) }

// A TLS session is resumed on the next connection within its lifetime, but
// not after the lifetime, and not by a reloaded network.
func TestSessionResumption(t *testing.T) {
	dir, ca := t.TempDir(), newIssuer(t)
	_, _, serverPair := ca.leaf(t, dir, "server", false, []net.IP{net.IPv4(127, 0, 0, 1)})
	clientCert, clientKey, _ := ca.leaf(t, dir, "gateway", true, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	resumed := make(chan bool, 4)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		resumed <- r.TLS.DidResume
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{serverPair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	s.StartTLS()
	t.Cleanup(s.Close)
	u := policy.Upstream{ID: "u", URL: "https://" + s.Listener.Addr().String(), TLS: "full"}
	load := func() *Network {
		n, err := LoadNetwork(false, []ProfileSettings{{ID: "full", CAFile: ca.file(t, dir), ClientCertificateFile: clientCert, ClientKeyFile: clientKey}}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	noPool := PoolSettings{}
	for _, step := range []struct {
		name string
		aged time.Duration // added to each session's age after every connection
		want []bool
	}{
		{"within the lifetime", time.Minute, []bool{false, true}},
		{"after the lifetime", time.Hour, []bool{false, false}},
		{"after a reload", 0, []bool{false}},
	} {
		network := load()
		_, send := forwarder(t, network, noPool, u, http.MethodGet)
		for i, want := range step.want {
			if reason := send(); reason != "" {
				t.Fatalf("%s: %q", step.name, reason)
			}
			if got := <-resumed; got != want {
				t.Fatalf("%s: connection %d resumed %v, want %v", step.name, i+1, got, want)
			}
			age(network, step.aged)
		}
	}
}
