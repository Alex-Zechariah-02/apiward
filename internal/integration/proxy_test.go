// Forwarding through the reverse proxy: round trips, metadata and upstream
// selection.

package integration

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// An admitted request reaches the upstream with its method, target,
// query, body and ordinary headers intact, without the client credential and
// with the gateway's own correlation headers; the upstream response returns
// to the client unchanged.
func TestForwardedRequestAndResponseRoundTrip(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.A.Handle = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("X-Upstream", "kept")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if _, err := io.WriteString(w, `{"ok":true}`); err != nil {
			t.Errorf("writing the upstream response: %v", err)
			return true
		}
		return true
	}
	e.Start(gatewaytest.Binaries.Plain)
	g := e.Status().Generation

	resp, body := e.Exchange(http.MethodPost, "/a/item?q=1&q=2&x=%20y", "application/json; charset=utf-8", `{"n":1}`,
		"X-Custom", "kept", "Accept", "application/json", "Authorization", "Bearer secret-token")
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("X-Upstream") != "kept" || body != `{"ok":true}` {
		t.Fatalf("response %d %v %q", resp.StatusCode, resp.Header, body)
	}

	got := e.A.Receipts()
	if len(got) != 1 {
		t.Fatalf("%d receipts, want 1", len(got))
	}
	r := got[0]
	h := r.Headers
	switch {
	case r.Method != http.MethodPost || r.Target != "/a/item?q=1&q=2&x=%20y" || r.Body != `{"n":1}`:
		t.Errorf("request line or body changed: %s %s %q", r.Method, r.Target, r.Body)
	case h.Get("Content-Type") != "application/json; charset=utf-8" || h.Get("Content-Length") != "7":
		t.Errorf("entity headers changed: %v", h)
	case h.Get("X-Custom") != "kept" || h.Get("Accept") != "application/json":
		t.Errorf("ordinary headers not preserved: %v", h)
	case r.Authorization:
		t.Error("client credential reached the upstream")
	case r.Generation != g || len(r.RequestID) != 32:
		t.Errorf("gateway headers: generation %q request id %q", r.Generation, r.RequestID)
	}
	e.AssertReceipts(1, 0, 0)
}

// The forwarding metadata of an admitted request, as the upstream and the
// client receive it: the Host and the raw query are kept; hop-by-hop fields
// are removed, except a TE that asks for trailers; the X-Forwarded-* fields
// carry the proxy's own view, never the client's values; Via names the
// gateway after any earlier hop. A client's Forwarded field is removed, and
// the upstream is told to close its one-request connection. The response
// keeps the upstream's Server field, loses hop-by-hop fields and gains Via.
func TestForwardedRequestMetadata(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.A.Handle = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Server", "upstream-server")
		w.Header().Set("Keep-Alive", "timeout=99")
		if _, err := io.WriteString(w, "A ok"); err != nil {
			t.Errorf("writing the upstream response: %v", err)
			return true
		}
		return true
	}
	e.Start(gatewaytest.Binaries.Plain)

	resp, body := e.RawResponse("GET /a/x?b=1;c=2&d=%zz HTTP/1.1\r\nHost: gw.example:8443\r\n" +
		"X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: https\r\n" +
		"Forwarded: for=203.0.113.9;host=evil.example\r\nVia: 1.0 client-proxy\r\n" +
		"Keep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nTE: trailers\r\nConnection: close\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "A ok" {
		t.Fatalf("response %d %q", resp.StatusCode, body)
	}
	e.AssertReceipts(1, 0, 0)
	got := e.A.Receipts()[0]
	h := got.Headers
	checks := []struct {
		name, got, want string
	}{
		{"request-target", got.Target, "/a/x?b=1;c=2&d=%zz"},
		{"Host", got.Host, "gw.example:8443"},
		{"X-Forwarded-For", strings.Join(h.Values("X-Forwarded-For"), "|"), "127.0.0.1"},
		{"X-Forwarded-Host", strings.Join(h.Values("X-Forwarded-Host"), "|"), "gw.example:8443"},
		{"X-Forwarded-Proto", strings.Join(h.Values("X-Forwarded-Proto"), "|"), "http"},
		{"Forwarded", strings.Join(h.Values("Forwarded"), "|"), ""},
		{"Via", strings.Join(h.Values("Via"), "|"), "1.0 client-proxy|1.1 gateway"},
		{"Te", h.Get("Te"), "trailers"},
		{"Keep-Alive", h.Get("Keep-Alive"), ""},
		{"Proxy-Connection", h.Get("Proxy-Connection"), ""},
		// The client's Connection field ends at the gateway.
		{"Connection", h.Get("Connection"), ""},
		{"response Via", strings.Join(resp.Header.Values("Via"), "|"), "1.1 gateway"},
		{"response Server", resp.Header.Get("Server"), "upstream-server"},
		{"response Keep-Alive", resp.Header.Get("Keep-Alive"), ""},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.name, c.got, c.want)
		}
	}
}

// Nothing in the request can choose the destination.
func TestClientCannotSelectUpstream(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)

	decoy := e.C.Addr
	attempts := []string{
		"GET /a/x HTTP/1.1\r\nHost: " + decoy + "\r\n",
		"GET /a/x HTTP/1.1\r\nHost: gw\r\nX-Forwarded-Host: " + decoy + "\r\nX-Forwarded-Proto: https\r\nForwarded: host=" + decoy + "\r\n",
		"GET /a/x HTTP/1.1\r\nHost: gw\r\nX-Gateway-Upstream: C\r\nX-Gateway-Dial: " + decoy + "\r\nX-Gateway-Operation: denied\r\n",
		"GET /a/x?upstream=C&dial=" + decoy + "&operation=read-b HTTP/1.1\r\nHost: gw\r\n",
		"GET /a/" + decoy + " HTTP/1.1\r\nHost: gw\r\n",
	}
	for _, request := range attempts {
		code, _ := e.Raw(request + "Connection: close\r\n\r\n")
		if code != http.StatusOK {
			t.Errorf("%q: status %d, want 200 from the bound upstream", request, code)
		}
	}
	e.AssertReceipts(len(attempts), 0, 0)
	for _, r := range e.A.Receipts() {
		for name := range r.Headers {
			// The gateway sets the generation and, signing by default, the assertion.
			if strings.HasPrefix(name, "X-Gateway-") && name != "X-Gateway-Generation" && name != "X-Gateway-Assertion" {
				t.Errorf("client header %s reached the upstream", name)
			}
		}
	}

	// An absolute-form target naming the decoy names only the host: the
	// request still reaches only its bound upstream.
	if code, _ := e.Raw("GET http://" + decoy + "/a/x HTTP/1.1\r\nHost: " + decoy + "\r\nConnection: close\r\n\r\n"); code != http.StatusOK {
		t.Errorf("absolute-form target: %d", code)
	}
	e.AssertReceipts(len(attempts)+1, 0, 0)
}
