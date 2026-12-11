// Forwarded request integrity and metadata.

package gateway

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// An admitted request reaches the upstream with its method, target, body
// bytes and end-to-end headers unchanged and its body length declared,
// without the client credential, the proxy credential or any field the
// gateway did not receive; the upstream response returns unchanged.
func TestNativeForwardingRequestIntact(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	c, logs := serveNative(e, e.Policy(e.A, false), forwardTimeouts)
	g := c.Current().ID()
	e.A.Handle = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost {
			return false
		}
		w.Header().Set("X-Upstream", "kept")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(http.StatusCreated)
		if _, err := io.WriteString(w, `{"ok":true}`); err != nil {
			t.Errorf("writing the upstream response: %v", err)
			return true
		}
		return true
	}
	body := "{ \"n\" : 1,\t\"s\":\"é\\u00e9\" }"
	authHeader := "Bearer " + gatewaytest.Issuer.TokenFor(t, "alice")
	resp, reply := e.RawResponse(fmt.Sprintf("POST /a/item?q=1&q=2&x=%%20y HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n"+
		"Content-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\nX-Custom: kept\r\nAccept: application/json\r\n"+
		"Cookie: c=3\r\nUser-Agent: test-agent/1\r\nIdempotency-Key: key-0001\r\nAuthorization: %s\r\n"+
		"Proxy-Authorization: Basic c2VjcmV0\r\n\r\n%s", len(body), authHeader, body))
	if resp.StatusCode != http.StatusCreated || reply != `{"ok":true}` || resp.Header.Get("X-Upstream") != "kept" ||
		strings.Join(resp.Header.Values("Set-Cookie"), "|") != "a=1|b=2" || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("response %d %v %q", resp.StatusCode, resp.Header, reply)
	}
	got := e.A.Receipts()
	if len(got) != 1 {
		t.Fatalf("%d receipts, want 1", len(got))
	}
	r, h := got[0], got[0].Headers
	want := map[string]string{
		"Content-Type": "application/json; charset=utf-8", "Content-Length": fmt.Sprint(len(body)), "X-Custom": "kept",
		"Accept": "application/json", "Cookie": "c=3", "User-Agent": "test-agent/1", "Idempotency-Key": "key-0001",
		"Transfer-Encoding": "", "Accept-Encoding": "", "Proxy-Authorization": "", "Authorization": "",
	}
	for name, value := range want {
		if strings.Join(h.Values(name), "|") != value {
			t.Errorf("upstream received %s %q, want %q", name, h.Values(name), value)
		}
	}
	switch {
	case r.Method != http.MethodPost || r.Target != "/a/item?q=1&q=2&x=%20y" || r.Body != body:
		t.Errorf("request line or body changed: %s %s %q", r.Method, r.Target, r.Body)
	case r.Generation != g || len(r.RequestID) != 32:
		t.Errorf("gateway headers: generation %q request id %q", r.Generation, r.RequestID)
	}

	// Without a User-Agent or Accept-Encoding from the client, the upstream
	// receives none.
	if code, _ := e.Raw("GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n"); code != http.StatusOK {
		t.Fatalf("plain request: %d", code)
	}
	if h := e.A.Receipts()[1].Headers; h.Get("User-Agent") != "" || h.Get("Accept-Encoding") != "" {
		t.Errorf("fields the client did not send: User-Agent %q, Accept-Encoding %q", h.Get("User-Agent"), h.Get("Accept-Encoding"))
	}
	// Stopped, the controller has written every record, the outcomes too.
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"audit log": fmt.Sprint(e.AuditEvents()), "proxy log": logs.String()} {
		if strings.Contains(text, authHeader[7:]) || strings.Contains(text, "c2VjcmV0") {
			t.Errorf("the %s holds a credential", name)
		}
	}
	e.AssertReceipts(2, 0, 0)
}

// The forwarding metadata as the upstream and the client receive it: the
// Host and the raw query are kept; hop-by-hop fields are removed, except a TE
// that asks for trailers, and the transport closes its connection after the
// exchange; X-Forwarded-For carries the direct peer only, X-Forwarded-Host
// the inbound Host and X-Forwarded-Proto "http", never the client's values;
// the client's Forwarded field is removed; Via names the gateway after any
// earlier hop. Fields the client names in Connection are removed before the
// gateway sets its own, so naming them removes nothing the gateway sets. The
// response keeps the upstream's Server field, loses its hop-by-hop fields,
// including those it names in Connection, and gains Via.
func TestNativeForwardingMetadata(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	serveNative(e, e.Policy(e.A, false), forwardTimeouts)
	// Written raw: net/http would replace the Connection field of a handler's
	// response to a request that asked to close. The field does not say close
	// either: net/http drops the whole Connection field of a response that
	// does, so the proxy could not see a field it names.
	e.A.Handle = func(w http.ResponseWriter, r *http.Request) bool {
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijacking the upstream connection for a raw response: %v", err)
			return true
		}
		defer conn.Close()
		if _, err := buffered.WriteString("HTTP/1.1 200 OK\r\nServer: upstream-server\r\nKeep-Alive: timeout=99\r\nConnection: X-Hop\r\n" +
			"X-Hop: upstream-only\r\nProxy-Authenticate: Basic\r\nContent-Length: 4\r\n\r\nA ok"); err != nil {
			t.Errorf("writing the raw response: %v", err)
		}
		if err := buffered.Flush(); err != nil {
			t.Errorf("flushing the raw response: %v", err)
		}
		return true
	}
	forged := "X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: https\r\n" +
		"Forwarded: for=203.0.113.9;host=evil.example\r\nVia: 1.0 client-proxy\r\n" +
		"Keep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nTE: trailers\r\n"
	cases := []struct {
		name, connection, via string
	}{
		{"hop-by-hop fields", "close", "1.0 client-proxy|1.1 gateway"},
		{"forwarding fields named in Connection", "close, X-Forwarded-For, x-forwarded-host,Via, X-Forwarded-Proto, Forwarded", "1.1 gateway"},
	}
	for i, tc := range cases {
		resp, body := e.RawResponse("GET /a/x?b=1;c=2&d=%zz HTTP/1.1\r\nHost: gw.example:8443\r\n" + forged + "Connection: " + tc.connection + "\r\n\r\n")
		if resp.StatusCode != http.StatusOK || body != "A ok" {
			t.Fatalf("%s: response %d %q", tc.name, resp.StatusCode, body)
		}
		got := e.A.Receipts()[i]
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
			{"Via", strings.Join(h.Values("Via"), "|"), tc.via},
			{"Te", h.Get("Te"), "trailers"},
			{"Keep-Alive", h.Get("Keep-Alive"), ""},
			{"Proxy-Connection", h.Get("Proxy-Connection"), ""},
			// The client's Connection field ends at the gateway.
			{"Connection", h.Get("Connection"), ""},
			{"response Via", strings.Join(resp.Header.Values("Via"), "|"), "1.1 gateway"},
			{"response Server", resp.Header.Get("Server"), "upstream-server"},
			{"response Keep-Alive", resp.Header.Get("Keep-Alive"), ""},
			{"response X-Hop", resp.Header.Get("X-Hop"), ""},
			{"response Proxy-Authenticate", resp.Header.Get("Proxy-Authenticate"), ""},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s: %s %q, want %q", tc.name, c.name, c.got, c.want)
			}
		}
	}
	e.AssertReceipts(2, 0, 0)
}
