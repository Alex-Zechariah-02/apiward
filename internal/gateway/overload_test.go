// Overload caps: requests past data.max_in_flight are refused at INGRESS
// with Retry-After and recorded, and connections past data.max_connections
// are closed before any byte and counted.

package gateway

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/connections"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

func TestInFlightCapRefuses(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	c, _, f := serveEnforcement(e, e.Policy(e.A, true), pipeline.Limits{MaxInFlight: 1})
	held, proceed := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(proceed) })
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
	select {
	case <-held:
	case <-time.After(30 * time.Second):
		t.Fatal("the held request was not forwarded")
	}

	resp, body := e.Exchange(http.MethodGet, "/a/x", "", "")
	_, refused := gatewaytest.RequestID(resp, body)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "1" || !strings.Contains(body, "overloaded") {
		t.Fatalf("second request at the cap: %d Retry-After %q, %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	release()
	// The next request goes on the held request's own connection: the server
	// reads it only after that handler returned, which is when its place is
	// free. A new connection could be served before then.
	reader := bufio.NewReader(conn)
	for _, step := range []string{"the held request", "the request after it"} {
		if step != "the held request" {
			if _, err := io.WriteString(conn, "GET /a/x HTTP/1.1\r\nHost: gw\r\n\r\n"); err != nil {
				t.Fatalf("%s: %v", step, err)
			}
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s: reading the response body: %v", step, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", step, resp.StatusCode, body)
		}
	}
	checkIngressSummary(t, e, c, map[string]int{"overloaded": 1}, []string{refused})
}

func TestConnectionCapClosesExtra(t *testing.T) {
	t.Parallel()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := make(chan struct{}, 4)
	l := connections.Cap(inner, 1, func() { refused <- struct{}{} })
	accepted := make(chan net.Conn, 4)
	accepting := make(chan struct{})
	var conns []net.Conn
	t.Cleanup(func() {
		l.Close()
		<-accepting
		for _, conn := range conns {
			conn.Close()
		}
	})
	go func() {
		defer close(accepting)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conns = append(conns, conn)
			accepted <- conn
		}
	}()
	dial := func() net.Conn {
		conn, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	dial()
	first := <-accepted
	extra := dial()
	<-refused
	if err := extra.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := extra.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("connection past the cap: read %d, %v; want closed", n, err)
	}
	first.Close()
	dial()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("a connection after one closed was not accepted")
	}
}

// A request whose body is still arriving holds its connection, not an
// in-flight place: with one place, other requests are still served.
func TestSlowBodyTakesNoPlace(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	_, h, _ := serveEnforcement(e, e.Policy(e.A, true), pipeline.Limits{MaxInFlight: 1})
	read := make(chan struct{})
	upload := io.MultiReader(strings.NewReader("{"), &blockedReader{read: read, end: t.Context().Done()},
		strings.NewReader(`"a":"bc"}`))
	req := httptest.NewRequest(http.MethodPost, "/a/item", upload)
	req.ContentLength = 10
	req.Host = "gw"
	req.Header.Set("Content-Type", "application/json")
	served := make(chan struct{})
	recorder := httptest.NewRecorder()
	go func() {
		defer close(served)
		h.ServeHTTP(recorder, req)
	}()
	// The test's context ends before cleanups run, which ends the upload.
	t.Cleanup(func() {
		<-served
		if recorder.Code != http.StatusOK {
			t.Errorf("slow upload: %d, want %d", recorder.Code, http.StatusOK)
		}
	})
	select {
	case <-read:
	case <-time.After(30 * time.Second):
		t.Fatal("the slow upload's body was not started")
	}
	for range 10 {
		resp, body := e.Exchange(http.MethodGet, "/a/x", "", "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request beside a slow upload: %d %s", resp.StatusCode, body)
		}
	}
}

// blockedReader reports the body's first read, then stays open until end:
// the request carrying it waits inside the gateway's body read.
type blockedReader struct {
	read chan struct{}
	end  <-chan struct{}
}

func (b *blockedReader) Read([]byte) (int, error) {
	close(b.read)
	<-b.end
	return 0, io.EOF
}
