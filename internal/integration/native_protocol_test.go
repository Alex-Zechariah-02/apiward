// Native data-plane protocol, stalls and cancellation.

package integration

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// The data plane serves HTTP/1.0 and HTTP/1.1 in plain text, nothing else,
// with its configured header, body and timeout limits. Every request it
// refuses itself reaches no upstream.
func TestNativeDataPlaneProtocol(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	const (
		readTimeout   = 2 * time.Second
		timeoutMargin = time.Second
	)
	settings := e.NativeSettings()
	data := gatewaytest.Section(settings, "data")
	data["max_body_bytes"] = 512
	data["max_header_bytes"] = 8192
	data["read_header_timeout"] = "1s"
	data["read_timeout"] = readTimeout.String()
	data["idle_timeout"] = "1s"
	e.WriteNative(settings)
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Plain)

	resp, body := e.RawResponse("GET /a/x HTTP/1.1\r\nHost: api.example:8080\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "A ok" || resp.Proto != "HTTP/1.1" {
		t.Fatalf("HTTP/1.1 request: %s %d %q", resp.Proto, resp.StatusCode, body)
	}
	if r := e.A.Receipts()[0]; r.Host != "api.example:8080" || r.Headers.Get("X-Forwarded-For") != "127.0.0.1" || r.Headers.Get("Via") != "1.1 gateway" {
		t.Fatalf("forwarded Host %q, X-Forwarded-For %q, Via %q", r.Host, r.Headers.Get("X-Forwarded-For"), r.Headers.Get("Via"))
	}
	if code, body := e.Raw("GET /a/x HTTP/1.0\r\nHost: gw\r\n\r\n"); code != http.StatusOK || body != "A ok" {
		t.Fatalf("HTTP/1.0 request: %d %q", code, body)
	}
	e.AssertReceipts(2, 0, 0)

	// Cleartext HTTP/2 with prior knowledge is not served.
	if resp, err := newPriorKnowledgeClient(t).Get("http://" + e.DataAddr + "/a/x"); err == nil {
		resp.Body.Close()
		t.Fatalf("an HTTP/2 request was answered: %s %d", resp.Proto, resp.StatusCode)
	}
	// TLS is not served.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", e.DataAddr, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		conn.Close()
		t.Fatal("a TLS handshake succeeded")
	}

	// Request forms enforcement refuses at INGRESS, each counted in the
	// ingress summary.
	var ingressIDs []string
	for _, request := range []string{
		"GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
		"OPTIONS * HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n",
		"GET http://user@" + e.A.Addr + "/a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n",
		"CONNECT " + e.A.Addr + " HTTP/1.1\r\nHost: " + e.A.Addr + "\r\nConnection: close\r\n\r\n",
		"GET /a/x HTTP/1.1\r\nHost: gw\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
	} {
		resp, body := e.RawResponse(request)
		_, id := gatewaytest.RequestID(resp, body)
		ingressIDs = append(ingressIDs, id)
		if resp.StatusCode != http.StatusBadRequest || id == "" {
			t.Errorf("%q: %d %s", strings.SplitN(request, "\r\n", 2)[0], resp.StatusCode, body)
		}
	}
	// Requests net/http itself refuses before any handler runs.
	for request, want := range map[string]int{
		"GET /a/x HTTP/1.1\r\nConnection: close\r\n\r\n":                                      http.StatusBadRequest,
		"GET /a/x HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: close\r\n\r\n":                http.StatusBadRequest,
		"GET /a/x HTTP/1.1\r\nHost: gw\r\nX-Big: " + strings.Repeat("x", 16<<10) + "\r\n\r\n": http.StatusRequestHeaderFieldsTooLarge,
		"GET /a/x HTTP/2.1\r\nHost: gw\r\n\r\n":                                               http.StatusHTTPVersionNotSupported,
	} {
		if code := e.RawStatus(request); code != want {
			t.Errorf("%q: %d, want %d", strings.SplitN(request, "\r\n", 2)[0], code, want)
		}
	}
	e.AssertReceipts(2, 0, 0)

	// The global body ceiling of 512 bytes, below the operation's 1024,
	// bounds the actual bytes of declared and chunked bodies alike.
	object := func(n int) string { return `{"p":"` + strings.Repeat("x", n-8) + `"}` }
	for _, tc := range []struct {
		size int
		want int
	}{{512, http.StatusOK}, {513, http.StatusRequestEntityTooLarge}} {
		document := object(tc.size)
		if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", document); code != tc.want {
			t.Errorf("declared %d-byte body: %d, want %d", tc.size, code, tc.want)
		}
		chunked := fmt.Sprintf("POST /a/item HTTP/1.1\r\nHost: gw\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(document), document)
		if code, _ := e.Raw(chunked); code != tc.want {
			t.Errorf("chunked %d-byte body: %d, want %d", tc.size, code, tc.want)
		}
	}
	if got := e.A.Receipts(); len(got) != 4 || len(got[2].Body) != 512 || len(got[3].Body) != 512 {
		t.Fatalf("receipts after the body limits: %d", len(got))
	}

	// A declared body that stops arriving ends once read_timeout has passed
	// since the request began: refused at INGRESS (counted below, without a
	// record of its own), not handed on.
	started := time.Now()
	resp, body = e.RawResponse("POST /a/item HTTP/1.1\r\nHost: gw\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"p\":\"")
	elapsed := time.Since(started)
	_, stalledID := gatewaytest.RequestID(resp, body)
	if resp.StatusCode != http.StatusBadRequest || elapsed < readTimeout || elapsed > readTimeout+timeoutMargin {
		t.Errorf("stalled body: %d %s after %s", resp.StatusCode, body, elapsed)
	}

	// A request header that does not arrive within read_header_timeout ends
	// the connection, and an idle kept connection ends after idle_timeout.
	for name, start := range map[string]string{
		"incomplete header": "GET /a/x HTTP/1.1\r\nHost: gw\r\n",
		"idle connection":   "GET /a/x HTTP/1.1\r\nHost: gw\r\n\r\n",
	} {
		conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, start); err != nil {
			t.Fatalf("%s: writing the request: %v", name, err)
		}
		begun := time.Now()
		if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("%s: setting the read deadline: %v", name, err)
		}
		reader := bufio.NewReader(conn)
		if name == "idle connection" {
			resp, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatalf("%s: draining the response: %v", name, err)
			}
			resp.Body.Close()
			begun = time.Now()
		}
		_, err = reader.ReadByte()
		elapsed := time.Since(begun)
		conn.Close()
		if !errors.Is(err, io.EOF) || elapsed < 800*time.Millisecond || elapsed > 4*time.Second {
			t.Errorf("%s: closed after %s (%v), want about 1s", name, elapsed, err)
		}
	}
	e.AssertReceipts(5, 0, 0)
	// Targets: the asterisk and absolute forms above and the HTTP/2 preface
	// ("PRI *") of the prior-knowledge client; the declared and the chunked
	// 513-byte bodies are the ingress refusals by size, and the stalled body
	// the one failed read.
	want := map[string]int{"upgrade": 2, "target": 3, "connect": 1, "too_large": 2, "read_failed": 1}
	if got := e.IngressSummary(); !maps.Equal(got, want) {
		t.Errorf("ingress summary %v, want %v", got, want)
	}
	if ev := gatewaytest.RecordOf(e.AuditEvents(), []string{stalledID}); ev != nil {
		t.Errorf("stalled body recorded on its own: %v", ev)
	}
	if ev := gatewaytest.RecordOf(e.AuditEvents(), ingressIDs); ev != nil {
		t.Errorf("ingress refusal recorded on its own: %v", ev)
	}
}

// newPriorKnowledgeClient returns a client that speaks HTTP/2 over plain
// connections without negotiating it first.
func newPriorKnowledgeClient(t *testing.T) *http.Client {
	transport := &http.Transport{Protocols: new(http.Protocols)}
	transport.Protocols.SetUnencryptedHTTP2(true)
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 30 * time.Second}
}

// A response that stalls after its header is cut off after the upstream
// read-idle bound, and a client that leaves cancels its upstream request:
// both through the native process, each recorded as what happened.
func TestNativeResponseStallAndCancellation(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, true), gatewaytest.SeedOptions{})
	settings := e.NativeSettings()
	gatewaytest.Section(settings, "upstream")["read_idle_timeout"] = "1s"
	e.WriteNative(settings)
	cancelled := make(chan string, 2)
	// A streamed response, which the proxy passes on as it arrives.
	e.A.Handle = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusOK)
		if _, err := io.WriteString(w, "0123456789"); err != nil {
			t.Errorf("writing the stalled response: %v", err)
			return true
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flushing the stalled response: %v", err)
		}
		<-r.Context().Done()
		cancelled <- "A"
		return true
	}
	e.B.Handle = func(w http.ResponseWriter, r *http.Request) bool {
		<-r.Context().Done()
		cancelled <- "B"
		return true
	}
	e.Start(gatewaytest.Binaries.Plain)

	started := time.Now()
	resp, conn := e.OpenResponse("GET /a/stalls HTTP/1.1\r\nHost: gw\r\n\r\n")
	data, err := io.ReadAll(resp.Body)
	conn.Close()
	elapsed := time.Since(started)
	if resp.StatusCode != http.StatusOK || string(data) != "0123456789" || !errors.Is(err, io.ErrUnexpectedEOF) || elapsed > 4*time.Second {
		t.Fatalf("stalled response: %d %q %v after %s", resp.StatusCode, data, err, elapsed)
	}
	select {
	case who := <-cancelled:
		if who != "A" {
			t.Fatalf("cancelled %s", who)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream request A was not cancelled after the stall")
	}
	id := e.A.Receipts()[0].RequestID
	if outcome := gatewaytest.FindEvent(e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.FindEvent(events, audit.RequestForwarded, id) != nil
	}), audit.RequestForwarded, id); outcome == nil || outcome["error"] != "upstream_incomplete" {
		t.Fatalf("stall outcome %v", outcome)
	}

	conn, err = net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET /b/waits HTTP/1.1\r\nHost: gw\r\n\r\n"); err != nil {
		t.Fatalf("writing the cancellation request: %v", err)
	}
	gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the upstream receipt", func() bool { return e.B.Count() == 1 })
	conn.Close()
	select {
	case who := <-cancelled:
		if who != "B" {
			t.Fatalf("cancelled %s", who)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream request was not cancelled after the client left")
	}
	id = e.B.Receipts()[0].RequestID
	outcome := gatewaytest.FindEvent(e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.FindEvent(events, audit.RequestForwarded, id) != nil
	}), audit.RequestForwarded, id)
	if outcome == nil || outcome["reason"] != "client_cancelled" || outcome["decision"] != "upstream_failure" {
		t.Fatalf("cancellation outcome %v", outcome)
	}
}
