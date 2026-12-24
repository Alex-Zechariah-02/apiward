// Pool lifecycle races: an idle timer that fired for an earlier idle
// interval, and a request that read the network before a reload.

package forward

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// steppedClock moves by step before each reading and announces the reading.
type steppedClock struct {
	mu    sync.Mutex
	now   time.Time
	step  time.Duration
	reads chan struct{}
}

func (c *steppedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(c.step)
	c.reads <- struct{}{}
	return c.now
}

func (c *steppedClock) advance(step time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.step = step
}

// An idle timer that fires before the connection's deadline, as one from an
// earlier idle interval does, leaves the connection for the next request;
// one that fires past the deadline closes it.
func TestStaleIdleTimerKeepsConnection(t *testing.T) {
	t.Parallel()
	closing := make(chan struct{}, 8)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closing <- struct{}{}
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	proxy, send := forwarder(t, closed(), PoolSettings{MaxIdle: 1, IdleTimeout: 10 * time.Millisecond}, policy.Upstream{ID: "u", Dial: s.Listener.Addr().String()}, http.MethodGet)
	// Each request reads the clock twice: when it leaves the connection idle
	// and when the timer fires. There is room to spare, so no reading waits.
	clock := &steppedClock{now: time.Now(), reads: make(chan struct{}, 8)}
	proxy.pool.clock = clock
	await := func(event <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-event:
		case <-time.After(10 * time.Second):
			t.Fatalf("no %s", what)
		}
	}
	if reason := send(); reason != "" {
		t.Fatalf("request: %q", reason)
	}
	await(clock.reads, "deadline")
	await(clock.reads, "timer")
	clock.advance(time.Hour)
	if reason := send(); reason != "" {
		t.Fatalf("second request: %q", reason)
	}
	if stats := proxy.Stats(); stats.Dials != 1 || stats.Reuses != 1 {
		t.Fatalf("%d dials and %d reuses, want the first connection reused", stats.Dials, stats.Reuses)
	}
	await(closing, "close of a connection idle past its deadline")
	requireIdle(t, proxy.pool, 0)
}

// A request holding the network from before a reload does not replace the
// newer one, so it cannot close the connections made under it.
func TestRetireKeepsNewerNetwork(t *testing.T) {
	older, newer := closed(), closed()
	p := newConnPool(testPool, &http.Transport{}, func() *Network { return newer })
	p.retire(newer)
	p.retire(older)
	if p.current != newer {
		t.Fatal("a request with the earlier network replaced the newer one")
	}
}
