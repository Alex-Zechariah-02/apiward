// A refusal of a request whose body the gateway has not read reaches a
// client that sends the whole body before reading the reply: the gateway
// discards the rest of the body for a bounded time before it closes, so its
// close does not reset the connection under the unread reply.

package gateway

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/timetest"
)

func TestRefusalReachesClientStillSendingBody(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	serveNative(e, e.Policy(e.A, false), forwardTimeouts)
	// Twice the default global ceiling, refused at ingress
	// from its declared length before any of it is read.
	const size = 2 * pipeline.DefaultMaxBody
	for attempt := range 5 {
		conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			conn.Close()
			t.Fatalf("attempt %d: deadline: %v", attempt, err)
		}
		request := fmt.Sprintf("POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", size, gatewaytest.SizedBody("", size))
		if _, err := io.WriteString(conn, request); err != nil {
			conn.Close()
			t.Fatalf("attempt %d: sending: %v", attempt, err)
		}
		// A loaded client reads its reply some time after sending.
		if err := timetest.Elapse(t.Context(), 300*time.Millisecond); err != nil {
			conn.Close()
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Fatalf("attempt %d: reply lost: %v", attempt, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !resp.Close {
			t.Errorf("attempt %d: %d, connection closed %v; want 413 with the connection closed", attempt, resp.StatusCode, resp.Close)
		}
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			conn.Close()
			t.Fatalf("attempt %d: read deadline: %v", attempt, err)
		}
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("attempt %d: connection after the 413: %v, want EOF", attempt, err)
		}
		conn.Close()
	}
}
