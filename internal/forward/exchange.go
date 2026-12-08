// Sending one request on a pooled upstream connection. Only
// ClientConn.RoundTrip sends, which has no retry of its own. A GET, HEAD or
// OPTIONS without a body that fails on a reused idle connection before any
// response byte (the upstream closed the kept connection) is sent once more
// on a new connection, as Go's transport and Caddy do; any other request is
// sent once, and one that fails on a reused connection fails like any
// exchange that had a connection.

package forward

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"
)

// pooled sends req on an idle connection to its bound endpoint or a new one,
// and resends it once on a new connection as the file header states. Forward
// has checked the binding.
func (p *upstreamProxy) pooled(req *http.Request, b *binding) (*http.Response, error) {
	pool := p.pool
	ctx := req.Context()
	e := b.destination.Endpoint()
	key := poolKey{network: b.network, scheme: e.Scheme(), address: e.Address(), profile: e.Profile()}
	pool.retire(key.network)
	if c := pool.take(key); c != nil {
		pool.reuses.Add(1)
		p.ejector.result(key.address, true, 0, p.clock.Now())
		return pool.reuse(req, c, key)
	}
	c, err := pool.dial(ctx, key)
	if err != nil {
		return nil, p.connectFailure(ctx, b, err)
	}
	p.ejector.result(key.address, true, 0, p.clock.Now())
	return pool.send(c, req)
}

func (p *connPool) reuse(req *http.Request, c *pooledConn, key poolKey) (*http.Response, error) {
	if !resendable(req) {
		return p.send(c, req)
	}
	ctx := req.Context()
	var answered atomic.Bool
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { answered.Store(true) }}
	res, err := p.send(c, req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err == nil || answered.Load() || ctx.Err() != nil {
		return res, err
	}
	fresh, dialErr := p.dial(ctx, key)
	if dialErr != nil {
		// The dial did not send a second attempt. The first may have reached the upstream.
		return nil, fmt.Errorf("%w (retry dial: %s)", err, dialErr.Error())
	}
	return p.send(fresh, req)
}

func (p *connPool) send(c *pooledConn, req *http.Request) (*http.Response, error) {
	res, err := c.conn.RoundTrip(req)
	p.sent(c)
	if err != nil {
		return nil, sentFailure(req.Context(), err)
	}
	return res, nil
}

// resendable reports a request that changes no data (RFC 9110 section 9.2.1)
// and carries no body, so sending it twice changes nothing upstream.
func resendable(req *http.Request) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return req.Body == nil || req.Body == http.NoBody
	}
	return false
}

// dial makes a new connection to key, reserved for one request, whose state
// hook returns it to the pool when its exchange ends.
func (p *connPool) dial(ctx context.Context, key poolKey) (*pooledConn, error) {
	p.dials.Add(1)
	dialCtx := withNetwork(ctx, key.network)
	conn, err := p.transport.NewClientConn(dialCtx, key.scheme, key.address)
	if err != nil {
		return nil, err
	}
	if err := conn.Reserve(); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	c := &pooledConn{conn: conn, key: key, state: connSending}
	c.timer = time.AfterFunc(p.settings.IdleTimeout, func() {
		if p.expire(c, time.Now()) {
			// #nosec G104 -- an expired idle connection: no request waits on its close
			c.conn.Close()
		}
	})
	c.timer.Stop()
	// Called when the exchange ends (the connection is available again)
	// or the connection fails.
	conn.SetStateHook(func(*http.ClientConn) { p.changed(c) })
	return c, nil
}
