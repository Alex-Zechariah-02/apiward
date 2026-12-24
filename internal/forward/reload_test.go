// Reload regressions for upstream connections whose dial spans a network change.

package forward

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestPooledDialKeepsTLSProfileAcrossReload(t *testing.T) {
	t.Parallel()
	first, second := newIssuer(t), newIssuer(t)
	firstCA, secondCA := first.file(t, t.TempDir()), second.file(t, t.TempDir())
	_, _, pair := second.leaf(t, t.TempDir(), "server", false, []net.IP{net.IPv4(127, 0, 0, 1)})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	initial := loadPinned(t, firstCA)
	rotated := loadPinned(t, secondCA)
	restored := loadPinned(t, firstCA)
	var current atomic.Pointer[Network]
	current.Store(initial)
	p, err := NewUpstreamProxy(bounds, testPool, current.Load, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	dial := p.pool.transport.DialTLSContext
	var reload sync.Once
	p.pool.transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// The pool has selected the key before the transport calls its TLS dialer.
		reload.Do(func() { current.Store(rotated) })
		return dial(ctx, network, address)
	}
	d := destination(t, policy.Upstream{ID: "u", URL: srv.URL, TLS: "pin"}, http.MethodGet)
	send := func() error {
		ctx := Bind(t.Context(), d, current.Load(), "")
		return p.Forward(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, "/x", nil))
	}
	if err := send(); !errors.Is(err, errCertificate) {
		t.Errorf("dial spanning the CA reload: got %v, want certificate refusal", err)
		if err == nil {
			requireIdle(t, p.pool, 1)
		}
	}
	current.Store(restored)
	if err := send(); !errors.Is(err, errCertificate) {
		t.Errorf("dial after restoring original CA: got %v, want certificate refusal", err)
	}

	current.Store(rotated)
	if err := send(); err != nil {
		t.Fatalf("dial using the rotated CA: %v", err)
	}
	requireIdle(t, p.pool, 1)
	current.Store(restored)
	if err := send(); !errors.Is(err, errCertificate) {
		t.Errorf("exchange after retiring rotated CA: got %v, want certificate refusal", err)
	}
}

func loadPinned(t *testing.T, ca string) *Network {
	t.Helper()
	n, err := LoadNetwork(false, []ProfileSettings{{ID: "pin", CAFile: ca}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDialKeepsAddressPolicyAcrossReload(t *testing.T) {
	t.Parallel()
	for name, settings := range map[string]PoolSettings{"pooled": testPool, "unpooled": {}} {
		t.Run(name, func(t *testing.T) {
			var current atomic.Pointer[Network]
			current.Store(closed())
			permissive := opened()
			p, err := NewUpstreamProxy(bounds, settings, current.Load, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			control := p.dialer.ControlContext
			if control == nil {
				t.Fatal("missing address check")
			}
			accepted := errors.New("address check accepted the test address")
			p.dialer.ControlContext = func(ctx context.Context, network, _ string, raw syscall.RawConn) error {
				current.Store(permissive)
				// Use a documentation address for the policy decision and stop before connect.
				if err := control(ctx, network, "192.0.2.10:80", raw); err != nil {
					return err
				}
				return accepted
			}
			d := destination(t, policy.Upstream{ID: "u", Dial: "127.0.0.1:1"}, http.MethodGet)
			ctx := Bind(t.Context(), d, current.Load(), "")
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/x", nil)
			if err := p.Forward(httptest.NewRecorder(), req); !errors.Is(err, errRefused) {
				t.Fatalf("dial spanning the address-policy reload: got %v, want destination refusal", err)
			}
		})
	}
}

// sameProfile must know of every field a connection depends on: each field
// of Network and profile is classified as compared or harmless, so a new
// field left out of the comparison fails here.
func TestProfileFieldsAreClassified(t *testing.T) {
	t.Parallel()
	classified := map[string]string{
		"Network.public":      "compared",
		"Network.profiles":    "compared",
		"Network.sessions":    "harmless",
		"profile.roots":       "compared",
		"profile.certificate": "compared",
		"profile.info":        "harmless",
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[Network](), reflect.TypeFor[profile]()} {
		for field := range typ.Fields() {
			name := typ.Name() + "." + field.Name
			if _, ok := classified[name]; !ok {
				t.Errorf("%s is not classified as compared or harmless", name)
			}
			delete(classified, name)
		}
	}
	for name := range classified {
		t.Errorf("%s is classified but is not a field", name)
	}
}

// A connection survives a reload only when the new network would have made
// it: the same public flag, CA pin and client certificate.
func TestSameProfile(t *testing.T) {
	t.Parallel()
	dir, ca := t.TempDir(), newIssuer(t)
	caFile := ca.file(t, dir)
	certFile, keyFile, _ := ca.leaf(t, dir, "client", true, nil)
	otherCert, otherKey, _ := ca.leaf(t, dir, "other", true, nil)
	otherCA := newIssuer(t).file(t, t.TempDir())
	load := func(public bool, s ProfileSettings) *Network {
		t.Helper()
		n, err := LoadNetwork(public, []ProfileSettings{s}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	pinned := ProfileSettings{ID: "pin", CAFile: caFile, ClientCertificateFile: certFile, ClientKeyFile: keyFile}
	n := load(false, pinned)
	for _, tc := range []struct {
		name  string
		other *Network
		want  bool
	}{
		{"an equal profile", load(false, pinned), true},
		{"another root pool", load(false, ProfileSettings{ID: "pin", CAFile: otherCA, ClientCertificateFile: certFile, ClientKeyFile: keyFile}), false},
		{"another client certificate", load(false, ProfileSettings{ID: "pin", CAFile: caFile, ClientCertificateFile: otherCert, ClientKeyFile: otherKey}), false},
		{"another value of public", load(true, pinned), false},
	} {
		if got := n.sameProfile(tc.other, "pin"); got != tc.want {
			t.Errorf("%s: sameProfile() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
