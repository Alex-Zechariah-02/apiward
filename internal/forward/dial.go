// Upstream connections share one network snapshot for the connect-time
// address check and TLS handshake.

package forward

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// Connection failures before any request byte is sent, each recorded as its
// own reason.
var (
	errRefused        = errors.New("destination refused")
	errHandshake      = errors.New("TLS handshake failed")
	errCertificate    = errors.New("upstream certificate invalid")
	errProfileMissing = errors.New("the upstream's TLS profile is not loaded")
)

type networkKey struct{}

func withNetwork(ctx context.Context, snapshot *Network) context.Context {
	return context.WithValue(ctx, networkKey{}, snapshot)
}

func dialNetwork(ctx context.Context) *Network {
	if snapshot, ok := ctx.Value(networkKey{}).(*Network); ok {
		return snapshot
	}
	return nil
}

// checkAddress runs after resolution so a DNS answer cannot bypass the address policy.
func checkAddress(ctx context.Context, _, address string, _ syscall.RawConn) error {
	addr, err := netip.ParseAddrPort(address)
	snapshot := dialNetwork(ctx)
	if err != nil || snapshot == nil || !compile.Allowed(addr.Addr(), snapshot.Public()) {
		return errRefused
	}
	return nil
}

// dial connects to address, after checkAddress, for plain and TLS upstreams.
// The transport starts its response-header timeout only once the whole
// request is written, so each write here may wait at most writeIdle for the
// upstream to take more; an upstream that stops reading cannot hold the
// exchange open.
func (p *upstreamProxy) dial(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := p.dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &writeBoundConn{Conn: conn, idle: p.writeIdle}, nil
}

// writeBoundConn sets a fresh write deadline before every write.
type writeBoundConn struct {
	net.Conn
	idle time.Duration
}

func (c *writeBoundConn) Write(b []byte) (int, error) {
	if err := c.Conn.SetWriteDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

// dialTLS connects to the https endpoint the request is bound to and
// completes the TLS handshake within the dial timeout. The transport passes
// the binding and network snapshot through the dial context.
func (p *upstreamProxy) dialTLS(ctx context.Context, network, address string) (net.Conn, error) {
	d, bound := Bound(ctx)
	e := d.Endpoint()
	snapshot := dialNetwork(ctx)
	if !bound || e == nil || e.Scheme() != "https" || e.Address() != address || snapshot == nil {
		return nil, errRefused
	}
	config, err := snapshot.clientConfig(e)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.dialer.Timeout)
	defer cancel()
	conn, err := p.dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	session := tls.Client(conn, config)
	if err := session.HandshakeContext(ctx); err != nil {
		err = errors.Join(err, conn.Close())
		if _, invalid := errors.AsType[*tls.CertificateVerificationError](err); invalid {
			return nil, fmt.Errorf("%w: %w", errCertificate, err)
		}
		return nil, fmt.Errorf("%w: %w", errHandshake, err)
	}
	return session, nil
}
