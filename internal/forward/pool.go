// The upstream connection pool: idle keep-alive connections per endpoint,
// each carrying one request at a time, lent to requests (exchange.go) and
// taken back, retired on a network reload and closed at shutdown.

package forward

import (
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// PoolSettings bound the idle connections kept to upstreams.
type PoolSettings struct {
	// MaxIdle is the most idle connections kept per endpoint; 0 sends every
	// request on a new connection closed after its response.
	MaxIdle int
	// IdleTimeout closes a connection idle this long. It must stay below the
	// upstream server's own idle timeout, so the gateway, not the upstream,
	// ends an idle connection.
	IdleTimeout time.Duration
	// EjectAfter is how many consecutive connection failures eject an
	// endpoint, so requests to it fail at once for a while; 0 never ejects.
	EjectAfter int
}

// poolKey names the connections one request may reuse: the same endpoint
// under the same loaded network settings, so a reload never reuses a
// connection made with an earlier TLS profile.
type poolKey struct {
	network                  *Network
	scheme, address, profile string
}

// connState is a pooled connection's lifecycle: sending (RoundTrip has not
// returned) becomes lent or closed, lent idle or closed, idle sending or
// closed, and closed is terminal. Only a lent connection may go back to the
// pool: Go's transport runs the state hook before RoundTrip hands over a
// bodyless response, and closing the connection then fails that response.
type connState int

const (
	connSending connState = iota
	connLent
	connIdle
	connClosed
)

// pooledConn is one keep-alive connection. state, deadline and its place in
// the pool's list change only under the pool's lock; the timer runs only
// while idle, and deadline ends the current idle interval.
type pooledConn struct {
	conn     *http.ClientConn
	key      poolKey
	timer    *time.Timer
	state    connState
	deadline time.Time
}

// connPool lends idle connections to requests and takes them back when
// their exchange has ended. Connections are closed outside the lock, since
// closing one may call its state hook, which takes the lock.
type connPool struct {
	settings PoolSettings
	// dials and reuses count the connections made and taken from the pool.
	dials, reuses atomic.Int64
	transport     *http.Transport // keep-alive; used only by NewClientConn
	network       func() *Network
	// mu is one lock for the whole pool: each hold is a few map operations,
	// so per-endpoint locks would add state without measurable gain.
	mu   sync.Mutex
	idle map[poolKey][]*pooledConn
	// clock gives and checks the idle deadlines.
	clock clock
	// current is the network of the newest request; idle connections made
	// under another are closed, so a reload never doubles the idle limit.
	current *Network
	closed  bool
}

func newConnPool(settings PoolSettings, base *http.Transport, network func() *Network) *connPool {
	transport := base.Clone()
	transport.DisableKeepAlives = false
	return &connPool{settings: settings, transport: transport, network: network, idle: map[poolKey][]*pooledConn{}, clock: wallClock{}}
}

// take returns an idle connection to key, reserved for one request, or nil.
// Reserve runs outside the lock: on a connection the upstream has just
// closed, it calls the state hook synchronously, and the hook takes the lock.
func (p *connPool) take(key poolKey) *pooledConn {
	for {
		c := p.pop(key)
		if c == nil {
			return nil
		}
		if c.conn.Reserve() == nil {
			return c
		}
		// #nosec G104 -- a dropped idle connection: no request waits on its close
		c.conn.Close()
	}
}

// pop removes the newest idle connection to key from the pool, or returns nil.
func (p *connPool) pop(key poolKey) *pooledConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.idle[key]
	if len(list) == 0 {
		delete(p.idle, key)
		return nil
	}
	last := len(list) - 1
	c := list[last]
	p.keep(key, slices.Delete(list, last, last+1))
	c.state = connSending
	c.timer.Stop()
	return c
}

// sent marks c lent once RoundTrip has returned, then settles it: a
// response without a body has already ended its exchange.
func (p *connPool) sent(c *pooledConn) {
	p.mu.Lock()
	if c.state == connSending {
		c.state = connLent
	}
	p.mu.Unlock()
	p.changed(c)
}

// changed puts c back once its exchange has ended, or drops it when it can
// no longer be used or the pool is full or closed.
func (p *connPool) changed(c *pooledConn) {
	p.mu.Lock()
	if c.conn.Err() != nil {
		mustClose := c.state != connClosed
		p.unlist(c)
		c.state = connClosed
		p.mu.Unlock()
		if !mustClose {
			return
		}
		// #nosec G104 -- the connection already failed; its exchange reported that
		c.conn.Close()
		return
	}
	if c.conn.Available() == 0 || c.state != connLent {
		p.mu.Unlock()
		return
	}
	if p.closed || c.key.network != p.current || len(p.idle[c.key]) >= p.settings.MaxIdle {
		c.state = connClosed
		p.mu.Unlock()
		// #nosec G104 -- a connection the pool cannot keep: no request waits on its close
		c.conn.Close()
		return
	}
	c.state = connIdle
	c.deadline = p.clock.Now().Add(p.settings.IdleTimeout)
	p.idle[c.key] = append(p.idle[c.key], c)
	c.timer.Reset(p.settings.IdleTimeout)
	p.mu.Unlock()
}

// expire takes c out of the pool when its idle timer fires and reports
// whether it did. A timer that fired for an earlier idle interval
// finds c lent again or idle with a later deadline, and leaves it.
func (p *connPool) expire(c *pooledConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.state != connIdle || p.clock.Now().Before(c.deadline) {
		return false
	}
	p.remove(c)
	return true
}

// unlist takes c out of the pool and reports whether it was idle there. A
// connection lent to a request is not idle, so it is left alone; the caller
// holds the lock.
func (p *connPool) unlist(c *pooledConn) bool {
	if c.state != connIdle {
		return false
	}
	p.remove(c)
	return true
}

// remove takes idle c out of its list for closing; the caller holds the lock.
func (p *connPool) remove(c *pooledConn) {
	c.state = connClosed
	c.timer.Stop()
	list := p.idle[c.key]
	if i := slices.Index(list, c); i >= 0 {
		p.keep(c.key, slices.Delete(list, i, i+1))
	}
}

// keep stores the idle list of key, deleting an empty one; the caller holds
// the lock.
func (p *connPool) keep(key poolKey, list []*pooledConn) {
	if len(list) == 0 {
		delete(p.idle, key)
		return
	}
	p.idle[key] = list
}

// retire makes n the current network when it is still the loaded one. Idle connections made under another
// network whose profile n holds unchanged (the same CA pin and client
// certificate, or no profile) move to n, so a reload that changes no TLS
// material causes no redial burst; the others, which no request can reuse,
// are closed.
func (p *connPool) retire(n *Network) {
	p.mu.Lock()
	// A request that read the network before a reload keeps the newer one.
	if p.current == n || n != p.network() {
		p.mu.Unlock()
		return
	}
	p.current = n
	var old []*pooledConn
	for key, list := range p.idle {
		if key.network == n {
			continue
		}
		delete(p.idle, key)
		if key.network.sameProfile(n, key.profile) {
			moved := key
			moved.network = n
			for _, c := range list {
				c.key = moved
			}
			p.idle[moved] = append(p.idle[moved], list...)
			continue
		}
		for _, c := range list {
			c.state = connClosed
			c.timer.Stop()
		}
		old = append(old, list...)
	}
	p.mu.Unlock()
	closeAll(old)
}

// close closes every idle connection and keeps no more; connections still
// carrying a request close when it ends.
func (p *connPool) close() {
	var all []*pooledConn
	p.mu.Lock()
	p.closed = true
	for key, list := range p.idle {
		for _, c := range list {
			c.state = connClosed
			c.timer.Stop()
		}
		all = append(all, list...)
		delete(p.idle, key)
	}
	p.mu.Unlock()
	closeAll(all)
}

func closeAll(conns []*pooledConn) {
	for _, c := range conns {
		// #nosec G104 -- idle connections being dropped: no request waits on their close
		c.conn.Close()
	}
}

// Stats are the pool's figures for the metrics: connections idle now, and
// connections dialled and reused since the start.
type Stats struct{ Idle, Dials, Reuses int64 }

// Stats reads the pool's figures; the idle count takes the pool's lock.
func (p *connPool) stats() Stats {
	p.mu.Lock()
	idle := 0
	for _, list := range p.idle {
		idle += len(list)
	}
	p.mu.Unlock()
	return Stats{Idle: int64(idle), Dials: p.dials.Load(), Reuses: p.reuses.Load()}
}
