// The longest an exchange can wait on its upstream.

package forward

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A request that stalls on a reused connection is sent again on a new one, so
// it can wait for two response headers; Longest counts both.
func TestLongestCountsTheResentRequest(t *testing.T) {
	t.Parallel()
	var requests atomic.Int64
	free := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		if requests.Add(1) > 1 {
			<-free
		}
	}))
	t.Cleanup(s.Close)
	t.Cleanup(func() { close(free) })
	timeouts := UpstreamTimeouts{Dial: 5 * time.Second, ResponseHeader: 500 * time.Millisecond, ReadIdle: 5 * time.Second}
	network := closed()
	proxy, err := NewUpstreamProxy(timeouts, testPool, func() *Network { return network }, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	to := destination(t, policy.Upstream{ID: "u", Dial: s.Listener.Addr().String()}, http.MethodGet)
	send := func() error {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		return proxy.Forward(httptest.NewRecorder(), r.WithContext(Bind(t.Context(), to, network, "")))
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if err := send(); FailureReason(err) != "outcome_unknown" {
		t.Fatalf("stalled request: %v, want outcome_unknown", err)
	}
	waits := time.Duration(requests.Load() - 1)
	if waits != 2 {
		t.Fatalf("the stalled request was sent %d times, want 2", waits)
	}
	if got, want := timeouts.Longest(), timeouts.Dial+waits*timeouts.ResponseHeader+timeouts.ReadIdle; got < want {
		t.Errorf("Longest is %v, but an exchange can take %v", got, want)
	}
}
