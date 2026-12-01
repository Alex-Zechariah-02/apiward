// Pool lifecycle races: an idle timer that fired for an earlier idle
// interval, and a request that read the network before a reload.

package forward

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A timer that fired for an earlier idle interval leaves a connection that
// is idle again alone; only one idle past its deadline is closed.
func TestStaleIdleTimerKeepsConnection(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(s.Close)
	proxy, send := forwarder(t, closed(), PoolSettings{MaxIdle: 1, IdleTimeout: time.Hour}, policy.Upstream{ID: "u", Dial: s.Listener.Addr().String()}, http.MethodGet)
	if reason := send(); reason != "" {
		t.Fatalf("request: %q", reason)
	}
	waitIdle(t, proxy.pool, 1)
	var c *pooledConn
	proxy.pool.mu.Lock()
	for _, list := range proxy.pool.idle {
		c = list[0]
	}
	proxy.pool.mu.Unlock()
	if proxy.pool.expire(c, time.Now()) {
		t.Fatal("a timer from an earlier idle interval closed a connection idle again")
	}
	if !proxy.pool.expire(c, time.Now().Add(time.Hour)) {
		t.Fatal("a connection idle past its timeout was kept")
	}
}

// A request holding the network from before a reload does not replace the
// newer one, so it cannot close the connections made under it.
func TestRetireKeepsNewerNetwork(t *testing.T) {
	older, newer := closed(), closed()
	p := newConnPool(testPool, &http.Transport{}, func() *Network { return newer }, func(*binding) {})
	p.retire(newer)
	p.retire(older)
	if p.current != newer {
		t.Fatal("a request with the earlier network replaced the newer one")
	}
}
