// Upstream fast-fail: ejection after repeated connection failures, one probe
// after the ejection time, and reset once the endpoint answers.

package forward

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// named is an endpoint at address.
func named(address string) endpoint { return endpoint{address: address} }

func TestEjectionAfterConnectFailures(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler:           http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ReadHeaderTimeout: time.Second,
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("upstream server: %v", err)
		}
	}()
	t.Cleanup(func() { server.Close() })
	// The dial hook connects to the upstream only once opened: its port is
	// bound once, at the start.
	open := atomic.Bool{}
	proxy, send := forwarder(t, closed(), PoolSettings{EjectAfter: 2}, policy.Upstream{ID: "u", Dial: listener.Addr().String()}, http.MethodGet)
	dial := proxy.transport.DialContext
	proxy.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if !open.Load() {
			return nil, net.ErrClosed
		}
		return dial(ctx, network, address)
	}
	for i := range 2 {
		if reason := send(); reason != "not_sent" {
			t.Fatalf("failure %d: %q, want not_sent", i+1, reason)
		}
	}
	if reason := send(); reason != "upstream_ejected" {
		t.Fatalf("after 2 failures: %q, want upstream_ejected", reason)
	}

	// Until the first ejection (1 s) ends every request is refused at once;
	// then one probe is sent, the endpoint answers, and it is no longer
	// ejected.
	open.Store(true)
	proxy.clock = shifted{proxy.clock, ejectFirst}
	if reason := send(); reason != "" {
		t.Fatalf("waiting for the probe: %q", reason)
	}
	for i := range 3 {
		if reason := send(); reason != "" {
			t.Fatalf("request %d after the endpoint recovered: %q", i+1, reason)
		}
	}
}

func TestEjectionDoublesAndProbesOnce(t *testing.T) {
	e := newEjector(1)
	now := time.Unix(0, 0)
	e.result(named("a"), false, 0, now)
	if ok, _ := e.admit(named("a"), now.Add(999*time.Millisecond)); ok {
		t.Fatal("admitted during the first ejection")
	}
	probeAt := now.Add(time.Second)
	ok, token := e.admit(named("a"), probeAt)
	if !ok || token == 0 {
		t.Fatal("after the ejection time, want one probe with a token")
	}
	if again, _ := e.admit(named("a"), probeAt); again {
		t.Fatal("after the ejection time, want exactly one probe")
	}
	e.result(named("a"), false, token, probeAt)
	if ok, _ := e.admit(named("a"), probeAt.Add(1999*time.Millisecond)); ok {
		t.Fatal("a failed probe must eject for twice as long")
	}
	ok, token = e.admit(named("a"), probeAt.Add(2*time.Second))
	if !ok || token == 0 {
		t.Fatal("a failed probe must allow a probe after twice as long")
	}
	e.settle(named("a"), token, true, probeAt) // the probe's client went away
	ok, token = e.admit(named("a"), probeAt.Add(2*time.Second))
	if !ok {
		t.Fatal("a probe whose client left must pass its turn on")
	}
	e.result(named("a"), true, token, probeAt.Add(2*time.Second))
	if ok, _ := e.admit(named("a"), probeAt.Add(2*time.Second)); !ok || len(e.states) != 0 {
		t.Fatal("a connection must reset the endpoint")
	}
}

// A request that never connected ejects from the instant its caller passes.
func TestSettleEjectsFromGivenInstant(t *testing.T) {
	e := newEjector(1)
	now := time.Unix(0, 0)
	e.settle(named("a"), 0, false, now)
	if ok, _ := e.admit(named("a"), now.Add(999*time.Millisecond)); ok {
		t.Fatal("admitted during the ejection")
	}
	if ok, token := e.admit(named("a"), now.Add(time.Second)); !ok || token == 0 {
		t.Fatal("after the ejection time, want one probe")
	}
}

func TestStaleRequestDoesNotDisruptActiveProbe(t *testing.T) {
	e := newEjector(1)
	now := time.Unix(0, 0)
	// Stale request admitted before ejection; then endpoint ejects and a probe starts.
	ok, stale := e.admit(named("a"), now)
	if !ok || stale != 0 {
		t.Fatal("initial request not admitted as non-probe")
	}
	e.result(named("a"), false, 0, now)
	probeAt := now.Add(time.Second)
	ok, active := e.admit(named("a"), probeAt)
	if !ok || active == 0 {
		t.Fatal("probe not admitted")
	}
	// Stale request's client cancels or fails while probe is still in flight.
	e.settle(named("a"), stale, true, probeAt)
	if again, _ := e.admit(named("a"), probeAt); again {
		t.Fatal("stale cancel released another request's active probe")
	}
	e.result(named("a"), false, stale, probeAt)
	if e.states[named("a")].probe != active {
		t.Fatal("stale failure disturbed active probe")
	}
}

func TestStaleConnectionCannotCompleteAnotherProbe(t *testing.T) {
	t.Parallel()
	e := newEjector(1)
	now := time.Unix(0, 0)
	allowed, stale := e.admit(named("a"), now)
	if !allowed {
		t.Fatal("initial connection attempt was refused")
	}
	e.result(named("a"), false, stale, now)
	probeAt := now.Add(ejectFirst)
	allowed, active := e.admit(named("a"), probeAt)
	if !allowed || active == 0 {
		t.Fatal("recovery probe was not admitted")
	}
	e.result(named("a"), true, stale, probeAt)
	if allowed, _ := e.admit(named("a"), probeAt); allowed {
		t.Fatal("a stale successful connection cleared the active recovery probe")
	}
	e.result(named("a"), true, active, probeAt)
	if allowed, _ := e.admit(named("a"), probeAt); !allowed {
		t.Fatal("the owning successful probe did not restore normal admission")
	}
}

func TestCompletedProbeCannotChangeLaterEjection(t *testing.T) {
	t.Parallel()
	e := newEjector(1)
	now := time.Unix(0, 0)
	e.result(named("a"), false, 0, now)
	firstAt := now.Add(ejectFirst)
	allowed, first := e.admit(named("a"), firstAt)
	if !allowed || first == 0 {
		t.Fatal("first probe was not admitted")
	}
	e.result(named("a"), false, first, firstAt)
	e.result(named("a"), true, first, firstAt)
	if allowed, _ := e.admit(named("a"), firstAt); allowed {
		t.Fatal("completed probe cleared the next ejection")
	}
	secondAt := firstAt.Add(2 * ejectFirst)
	allowed, second := e.admit(named("a"), secondAt)
	if !allowed || second == 0 || second == first {
		t.Fatal("second probe has no distinct ownership")
	}
	e.result(named("a"), true, second, secondAt)
	e.result(named("a"), false, first, secondAt)
	if allowed, token := e.admit(named("a"), secondAt); !allowed || token != 0 {
		t.Fatal("an old failed probe recreated ejection after successful recovery")
	}
}

// Each legal move of an endpoint's phase, and the results that must not move
// it: a non-probe result while ejected or probing, or another probe's token.
func TestEjectionPhases(t *testing.T) {
	t.Parallel()
	e := newEjector(2)
	now := time.Unix(0, 0)
	phaseOf := func() string {
		s := e.states[named("a")]
		if s == nil {
			return "none"
		}
		return [...]string{"counting", "ejected", "probing"}[s.phase]
	}
	step := func(name, want string) {
		t.Helper()
		if got := phaseOf(); got != want {
			t.Fatalf("%s: phase %s, want %s", name, got, want)
		}
	}
	e.result(named("a"), false, 0, now)
	step("a failure below the threshold", "counting")
	e.result(named("a"), false, 0, now)
	step("the threshold's failure", "ejected")
	e.result(named("a"), true, 0, now)
	step("a non-probe success while ejected", "ejected")
	_, token := e.admit(named("a"), now.Add(ejectFirst))
	step("the first request after the ejection time", "probing")
	e.result(named("a"), false, 0, now.Add(ejectFirst))
	e.result(named("a"), true, token+1, now.Add(ejectFirst))
	step("a non-probe failure and another token's success while probing", "probing")
	e.release(named("a"), token+1)
	e.release(named("b"), token)
	step("another probe's client left", "probing")
	e.release(named("a"), token)
	step("the probe's client left", "ejected")
	_, token = e.admit(named("a"), now.Add(ejectFirst))
	e.result(named("a"), false, token, now.Add(ejectFirst))
	step("a failed probe", "ejected")
	_, token = e.admit(named("a"), now.Add(3*ejectFirst))
	e.result(named("a"), true, token, now.Add(3*ejectFirst))
	step("a successful probe", "none")
}

// Requests arriving together after the ejection time start one probe only.
func TestEjectionOneProbeUnderConcurrency(t *testing.T) {
	t.Parallel()
	e := newEjector(1)
	now := time.Unix(0, 0)
	e.result(named("a"), false, 0, now)
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			if ok, token := e.admit(named("a"), now.Add(ejectFirst)); ok && token != 0 {
				admitted.Add(1)
			}
		})
	}
	wg.Wait()
	if got := admitted.Load(); got != 1 {
		t.Fatalf("%d probes admitted at once, want 1", got)
	}
}
