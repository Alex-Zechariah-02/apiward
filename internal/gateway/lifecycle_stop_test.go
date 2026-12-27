// Bounded controller stop and admission end.

package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

// Stop waits a bounded time for an admin request in progress, then closes its
// connection and reports the incomplete shutdown rather than a clean one.
func TestStopIsBoundedByStuckAdminRequest(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	c, _ := own(e, controllerConfig(e))
	entered := make(chan struct{})
	admin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		testAdmin(c).ServeHTTP(w, r)
	})
	if err := c.Start(admin); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", e.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The handler waits for a body that never arrives, up to the admin read
	// timeout, twice the shutdown wait.
	if _, err := fmt.Fprintf(conn, "POST /admin/session HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
		e.Admin, e.AdminOrigin()); err != nil {
		t.Fatalf("writing the stuck admin request: %v", err)
	}
	<-entered

	started := time.Now()
	err = c.Stop()
	elapsed := time.Since(started)
	if err == nil || !errors.Is(err, controller.ErrAdminShutdown) {
		t.Fatalf("Stop with a stuck admin request: %v", err)
	}
	if elapsed < controller.ShutdownWait || elapsed > controller.ShutdownWait+3*time.Second {
		t.Fatalf("Stop took %s, want about %s", elapsed, controller.ShutdownWait)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(conn); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the stuck connection is still open after Stop")
	}
	if again := c.Stop(); again == nil || again.Error() != err.Error() {
		t.Fatalf("repeated Stop: %v, want the first result %v", again, err)
	}
	assertReleased(t, c, controllerConfig(e))
}

// A mutation in progress when Stop is called completes, committed and
// audited, and every later one is refused as unavailable; concurrent Stop
// calls share one result. Each mutation runs as a registered producer, as the
// Admin API runs it. The next owner serves the last committed revision.
func TestStopWaitsForMutations(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	c, _ := own(e, controllerConfig(e))

	type result struct {
		outcome controller.Outcome
		status  int
	}
	results := make(chan []result, 1)
	go func() {
		defer close(results)
		var collected []result
		expected := int64(1)
		for i := 0; c.Audit().Register(); i++ {
			outcome, status := c.Publish(context.Background(), "test", controller.Change{
				ID:       fmt.Sprintf("during-stop-%d", i),
				Expected: expected,
				Policy:   gatewaytest.MustJSON(e.Policy(e.A, i%2 == 0)),
			})
			c.Audit().Release()
			collected = append(collected, result{outcome, status})
			if status != http.StatusOK {
				break
			}
			expected = outcome.Revision
		}
		results <- collected
	}()
	gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "three publications", func() bool {
		g := c.Current()
		return g != nil && g.Revision() >= 4
	})
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range errs {
		wg.Go(func() { errs[i] = c.Stop() })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	}

	committed := int64(1)
	outcome, status := c.Publish(context.Background(), "test", controller.Change{ID: "after-stop", Expected: 1, Policy: gatewaytest.MustJSON(e.Policy(e.A, false))})
	for _, r := range append(<-results, result{outcome, status}) {
		if r.status != http.StatusOK {
			if r.status != http.StatusServiceUnavailable || r.outcome.Reason != "UNAVAILABLE" {
				t.Fatalf("publication after the stop began: %d %+v", r.status, r.outcome)
			}
		} else {
			if r.outcome.Outcome != "committed" || r.outcome.Revision != committed+1 {
				t.Fatalf("publication %+v after revision %d", r.outcome, committed)
			}
			committed = r.outcome.Revision
		}
	}
	if status == http.StatusOK {
		t.Fatalf("publication after Stop: %+v", outcome)
	}

	again, _ := own(e, controllerConfig(e))
	if g := again.Current(); g == nil || g.Revision() != committed {
		t.Fatalf("after restart %+v, want revision %d", g, committed)
	}
	if err := again.Stop(); err != nil {
		t.Fatal(err)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM revision`); int64(n) != committed {
		t.Fatalf("%d revisions, want %d", n, committed)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE outcome = 'committed' AND audited_at IS NULL`); n != 0 {
		t.Fatalf("%d committed transitions without their audit receipt", n)
	}
}

// The stop begins by ending admission and every change of authority: a
// request that captured its generation earlier completes, while a request
// arriving after, on its kept connection or on another, is refused at
// CAPTURE; a mutation is refused, Start is refused and the controller reports
// it is stopping. The stop that follows writes every event of both requests.
func TestBeginStopEndsAdmission(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	c, _, f := serveEnforcement(e, e.Policy(e.A, true), pipeline.Limits{})
	held, proceed := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(proceed) })
	// Registered after the server's cleanup, so it runs first: a failure
	// before the release below cannot leave the held request blocking the
	// server's Close.
	t.Cleanup(release)
	f.setRespond(func(w http.ResponseWriter, r *http.Request) error {
		if r.URL.Path == "/a/held" {
			close(held)
			<-proceed
		}
		if _, err := io.WriteString(w, "forwarded"); err != nil {
			t.Errorf("writing the forwarded response: %v", err)
			return err
		}
		return nil
	})
	conn, err := net.Dial("tcp", e.DataAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /a/held HTTP/1.1\r\nHost: gw\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	<-held

	c.BeginStop()
	if got := c.Admission(); got != "stopping" || c.Current() != nil {
		t.Fatalf("after BeginStop: admission %q, generation %v", got, c.Current())
	}
	resp, body := e.Exchange(http.MethodGet, "/a/x", "", "")
	_, refused := gatewaytest.RequestID(resp, body)
	if resp.StatusCode != http.StatusServiceUnavailable || eventOf(e, refused, 1)["stage"] != "CAPTURE" {
		t.Fatalf("request after BeginStop: %d %s", resp.StatusCode, body)
	}
	if outcome, status := c.Publish(context.Background(), "test", controller.Change{ID: "after-begin-stop", Expected: 1, Policy: gatewaytest.MustJSON(e.Policy(e.A, false))}); status != http.StatusServiceUnavailable || outcome.Reason != "UNAVAILABLE" {
		t.Fatalf("publication after BeginStop: %d %+v", status, outcome)
	}
	if err := c.Start(testAdmin(c)); err == nil {
		t.Fatal("Start after BeginStop succeeded")
	}

	release()
	reader := bufio.NewReader(conn)
	first, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(first.Body)
	if err != nil {
		t.Fatal(err)
	}
	if first.StatusCode != http.StatusOK || string(data) != "forwarded" {
		t.Fatalf("request admitted before BeginStop: %d %q", first.StatusCode, data)
	}
	heldID := f.handed()[0].header.Get("X-Request-Id")
	if _, err := io.WriteString(conn, "GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	second, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err = io.ReadAll(second.Body)
	if err != nil {
		t.Fatal(err)
	}
	_, later := gatewaytest.RequestID(gatewaytest.Reply{StatusCode: second.StatusCode}, string(data))
	if second.StatusCode != http.StatusServiceUnavailable || len(f.handed()) != 1 {
		t.Fatalf("request on the kept connection after BeginStop: %d %s", second.StatusCode, data)
	}

	if err := c.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	events := e.AuditEvents()
	for _, want := range []struct{ kind, id string }{
		{"request.admitted", heldID}, {"request.forwarded", heldID}, {"request.rejected", refused}, {"request.rejected", later},
	} {
		if gatewaytest.FindEvent(events, want.kind, want.id) == nil {
			t.Errorf("no %s record for %s", want.kind, want.id)
		}
	}
}
