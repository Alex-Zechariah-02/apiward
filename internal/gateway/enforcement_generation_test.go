// Enforcement and captured generations.

package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// publishOnCapture is the controller as the handler's authority, publishing
// a new generation once, right after the first request captured the current
// one, so every later stage runs while another generation is current.
type publishOnCapture struct {
	*controller.Controller
	publish func()
	once    sync.Once
}

func (a *publishOnCapture) Current() *compile.Generation {
	g := a.Controller.Current()
	a.once.Do(a.publish)
	return g
}

// A request is decided by the one generation it captured, even when another
// is published while it is in progress: the body schema, the binding and the
// metadata all come from it. The next request uses the new generation.
func TestEnforcementUsesCapturedGeneration(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	c, _ := own(e, controllerConfig(e))
	captured := c.Current()

	// The next generation sends API a to B and requires the member "x".
	next := e.Policy(e.B, false)
	next.Operations[1].Body = storetest.JSONBody(1024, `{"type":"object","additionalProperties":true,"required":["x"],"properties":{"x":{"type":"integer"}}}`)
	outcomes := make(chan controller.Outcome, 1)
	f := serveAuthority(e, c, &publishOnCapture{Controller: c, publish: func() {
		published, status := c.Publish(context.Background(), "test", controller.Change{ID: "during-request", Expected: 1, Policy: gatewaytest.MustJSON(next)})
		if status != http.StatusOK {
			t.Errorf("publication during the request: %d %+v", status, published)
		}
		outcomes <- published
	}})
	resp, body := e.Exchange(http.MethodPost, "/a/item", "application/json", `{"n":1}`)
	var published controller.Outcome
	select {
	case published = <-outcomes:
	default:
		t.Fatal("nothing was published while the request was in progress")
	}
	if resp.StatusCode != http.StatusOK || published.Revision != 2 || c.Current().ID() != published.Generation {
		t.Fatalf("request during publication: %d %s; published %+v", resp.StatusCode, body, published)
	}
	got := f.handed()
	if len(got) != 1 || got[0].dial != e.A.Addr || got[0].header.Get("X-Gateway-Generation") != captured.ID() {
		t.Fatalf("handed %+v, want upstream A under %s", got, captured.ID())
	}
	if ev := eventOf(e, got[0].header.Get("X-Request-Id"), 2); ev["generation"] != captured.ID() || ev["upstream"] != "A" {
		t.Fatalf("outcome event %v", ev)
	}

	if code, body := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":1}`); code != http.StatusBadRequest {
		t.Fatalf("body refused by the new schema: %d %s", code, body)
	}
	if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"x":1}`); code != http.StatusOK {
		t.Fatalf("body valid under the new schema: %d", code)
	}
	got = f.handed()
	if len(got) != 2 || got[1].dial != e.B.Addr || got[1].header.Get("X-Gateway-Generation") != published.Generation {
		t.Fatalf("handed %+v, want upstream B under %s", got, published.Generation)
	}
	e.AssertReceipts(0, 0, 0)
}

// Without a usable generation nothing is admitted: none published, one past
// its deadline as a late timer would leave it (the controller then withdraws
// it rather than serve it), and a stopped controller.
func TestEnforcementWithoutUsableGeneration(t *testing.T) {
	t.Parallel()
	t.Run("none published", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		c, _ := own(e, controllerConfig(e))
		f := &memoryForwarder{}
		h, err := newHandler(c, pipeline.NewLimiter(policy.DefaultRateCounters), pipeline.Limits{}, f.forward)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/a/x", nil))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "gateway_unavailable") || len(f.handed()) != 0 {
			t.Fatalf("without authority: %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("past its deadline", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		document := e.Policy(e.A, false)
		gatewaytest.Seed(t, e.Database, document, gatewaytest.SeedOptions{})
		c, _ := own(e, controllerConfig(e))
		stale, err := compile.Compile(document, 1, time.Now().Add(-time.Second), policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		f := serveAuthority(e, c, fixedAuthority{Controller: c, generation: stale})
		resp, body := e.Exchange(http.MethodGet, "/a/x", "", "", "")
		_, id := gatewaytest.RequestID(resp, body)
		if resp.StatusCode != http.StatusServiceUnavailable || len(f.handed()) != 0 {
			t.Fatalf("expired generation: %d %s", resp.StatusCode, body)
		}
		if ev := eventOf(e, id, 1); ev["stage"] != "CAPTURE" || ev["error"] != "gateway_unavailable" {
			t.Fatalf("refusal event %v", ev)
		}
		e.AssertReceipts(0, 0, 0)
	})

	t.Run("controller stopped", func(t *testing.T) {
		e := gatewaytest.NewEnv(t)
		c, _, f := serveEnforcement(e, e.Policy(e.A, false), pipeline.Limits{})
		if code, _ := e.Get("/a/x"); code != http.StatusOK {
			t.Fatalf("before Stop: %d", code)
		}
		if err := c.Stop(); err != nil {
			t.Fatal(err)
		}
		if code, body := e.Get("/a/x"); code != http.StatusServiceUnavailable || !strings.Contains(body, "gateway_unavailable") {
			t.Fatalf("after Stop: %d %s", code, body)
		}
		if n := len(f.handed()); n != 1 {
			t.Fatalf("%d requests handed on, want 1", n)
		}
	})
}

// Concurrent requests during repeated publications: every request handed on
// carries the generation it was admitted under, its binding is that
// generation's upstream, and its outcome event names the same generation.
func TestEnforcementGenerationsUnderConcurrency(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	toA, toB := e.Policy(e.A, false), e.Policy(e.B, false)
	c, _, f := serveEnforcement(e, toA, pipeline.Limits{})
	var dials sync.Map // generation ID -> the dial of API a in it
	dials.Store(c.Current().ID(), e.A.Addr)

	// The first generation admits a request before the publisher starts, and
	// each client's last request waits for the second publication, so the
	// requests see more than one generation whatever the scheduler does.
	const workers, rounds = 8, 50
	const total = 1 + workers*rounds
	if code, body := e.Get("/a/x"); code != http.StatusOK {
		t.Fatalf("first request: %d %s", code, body)
	}
	done, moved := make(chan struct{}), make(chan struct{})
	published := 0
	var wg sync.WaitGroup
	wg.Go(func() {
		reached := sync.OnceFunc(func() { close(moved) })
		defer reached() // a failed publication must not hold the clients
		expected := int64(1)
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			policy, dial := toB, e.B.Addr
			if i%2 == 1 {
				policy, dial = toA, e.A.Addr
			}
			outcome, status := c.Publish(context.Background(), "test", controller.Change{ID: fmt.Sprintf("concurrent-%d", i), Expected: expected, Policy: gatewaytest.MustJSON(policy)})
			if status != http.StatusOK {
				t.Errorf("publication %d: %d %+v", i, status, outcome)
				return
			}
			dials.Store(outcome.Generation, dial)
			expected = outcome.Revision
			published++
			if published == 2 {
				reached()
			}
		}
	})
	var clients sync.WaitGroup
	for range workers {
		clients.Go(func() {
			for round := range rounds {
				if round == rounds-1 {
					<-moved
				}
				if code, body := e.Get("/a/x"); code != http.StatusOK {
					t.Errorf("request: %d %s", code, body)
				}
			}
		})
	}
	clients.Wait()
	close(done)
	wg.Wait()

	got := f.handed()
	if len(got) != total {
		t.Fatalf("%d requests handed on, want %d", len(got), total)
	}
	outcomes := map[string]string{} // request ID -> generation of its outcome event
	for _, ev := range e.EventsWhen(func(events []map[string]any) bool { return gatewaytest.CountKind(events, "request.forwarded") == total }) {
		if ev["kind"] == "request.forwarded" {
			requestID, ok := ev["request_id"].(string)
			if !ok {
				t.Fatalf("request_id is %T, want string", ev["request_id"])
			}
			generation, ok := ev["generation"].(string)
			if !ok {
				t.Fatalf("generation is %T, want string", ev["generation"])
			}
			outcomes[requestID] = generation
		}
	}
	seen := map[string]bool{}
	for _, h := range got {
		generation := h.header.Get("X-Gateway-Generation")
		dial, known := dials.Load(generation)
		if !known || h.dial != dial || outcomes[h.header.Get("X-Request-Id")] != generation {
			t.Fatalf("request under %s bound to %s (want %v), outcome event under %s",
				generation, h.dial, dial, outcomes[h.header.Get("X-Request-Id")])
		}
		seen[generation] = true
	}
	if published < 2 || len(seen) < 2 {
		t.Fatalf("%d publications, %d generations seen by requests", published, len(seen))
	}
	e.AssertReceipts(0, 0, 0)
}
