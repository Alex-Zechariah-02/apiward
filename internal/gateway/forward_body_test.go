// Forwarded request bodies and framing.

package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// Request bodies on the native path: the effective ceiling, the smaller of
// the global one (its default) and the operation's, bounds declared and
// chunked bodies alike; a body within it reaches the upstream byte for byte
// with its length declared, and one byte more reaches nothing. A chunked
// body's trailer fields stay behind. Expect: 100-continue behaves as before.
// Conflicting framing cannot carry a second request upstream.
func TestNativeForwardingBodies(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	const global = pipeline.DefaultMaxBody
	p := e.Policy(e.A, false)
	p.Operations = append(p.Operations,
		policy.Operation{ID: "large", API: "a", Method: "POST", Target: "/a/large", Access: "allow", Auth: "none", Body: storetest.JSONBody(2*global, storetest.AnyObject)},
		policy.Operation{ID: "small", API: "a", Method: "POST", Target: "/a/small", Access: "allow", Auth: "none", Body: storetest.JSONBody(global/2, storetest.AnyObject)},
		policy.Operation{ID: "equal", API: "a", Method: "POST", Target: "/a/equal", Access: "allow", Auth: "none", Body: storetest.JSONBody(global, storetest.AnyObject)},
	)
	serveNative(e, p, forwardTimeouts)
	ceilings := []struct {
		path    string
		ceiling int
	}{{"/a/large", global}, {"/a/small", global / 2}, {"/a/equal", global}}
	received := 0
	for _, op := range ceilings {
		for _, framing := range []string{"declared", "chunked"} {
			for _, size := range []int{op.ceiling, op.ceiling + 1} {
				name := fmt.Sprintf("%s, %s, %d bytes", op.path, framing, size)
				body := gatewaytest.SizedBody("", size)
				status, reply := e.SendBody(framing, op.path, body)
				if size > op.ceiling {
					if status != http.StatusRequestEntityTooLarge || e.A.Count() != received {
						t.Errorf("%s: %d (%s) with %d receipts, want 413 and none new", name, status, reply, e.A.Count())
					}
					continue
				}
				received++
				got := e.A.Receipts()
				if status != http.StatusOK || len(got) != received {
					t.Fatalf("%s: %d (%s) with %d receipts, want 200 and %d", name, status, reply, len(got), received)
				}
				last := got[received-1]
				if last.Body != body || last.Headers.Get("Content-Length") != fmt.Sprint(size) || last.Headers.Get("Transfer-Encoding") != "" {
					t.Errorf("%s: upstream received %d bytes (intact %v), Content-Length %q, Transfer-Encoding %q",
						name, len(last.Body), last.Body == body, last.Headers.Get("Content-Length"), last.Headers.Get("Transfer-Encoding"))
				}
			}
		}
	}
	e.ResetReceivers()

	body := `{"n":1}`
	status, reply := e.RawExchange("POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\n"+
		"Transfer-Encoding: chunked\r\nTrailer: X-Trailer\r\n\r\n"+fmt.Sprintf("%x\r\n%s\r\n", len(body), body)+"0\r\nX-Trailer: t\r\n\r\n", false)
	if status != http.StatusOK {
		t.Fatalf("chunked request with a trailer: %d (%s)", status, reply)
	}
	first := e.A.Receipts()[0]
	if first.Body != body || first.Headers.Get("Content-Length") != "7" || len(first.Trailer) != 0 || first.Headers.Get("Trailer") != "" {
		t.Errorf("upstream received body %q, Content-Length %q, trailers %v, Trailer field %q",
			first.Body, first.Headers.Get("Content-Length"), first.Trailer, first.Headers.Get("Trailer"))
	}

	// The client receives the gateway's 100 Continue and then the final
	// response; the upstream gets the buffered body without the expectation.
	resp, conn := e.OpenResponse("POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: 7\r\n\r\n")
	if resp.StatusCode != http.StatusContinue {
		t.Fatalf("interim response %d", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, body); err != nil {
		t.Fatalf("writing the expected body: %v", err)
	}
	reader := bufio.NewReader(conn)
	interims := 1
	final, err := http.ReadResponse(reader, nil)
	for err == nil && final.StatusCode == http.StatusContinue {
		interims++
		final, err = http.ReadResponse(reader, nil)
	}
	if err != nil || final.StatusCode != http.StatusOK || interims != 1 {
		t.Fatalf("final response %v after %d interim responses: %v", final, interims, err)
	}
	if second := e.A.Receipts()[1]; second.Body != body || second.Headers.Get("Expect") != "" {
		t.Errorf("upstream received body %q with Expect %q", second.Body, second.Headers.Get("Expect"))
	}

	// A declared length together with chunked framing on a connection kept
	// open: whatever net/http makes of it, the upstream receives at most the
	// one validated body, and the bytes after the chunked body are no part of
	// it. If they are read at all, they are a request of their own to the
	// gateway, which refuses GET /d.
	kept, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	if err := kept.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("setting the deadline on the kept connection: %v", err)
	}
	_, err = io.WriteString(kept, "POST /a/item HTTP/1.1\r\nHost: gw\r\nContent-Type: application/json\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"+
		fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(body), body)+"GET /d HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatalf("writing the request on the kept connection: %v", err)
	}
	responses := bufio.NewReader(kept)
	var statuses []int
	for {
		resp, err := http.ReadResponse(responses, nil)
		if err != nil {
			break
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatalf("draining response %v: %v", resp.Status, err)
		}
		statuses = append(statuses, resp.StatusCode)
	}
	if want := []int{http.StatusOK, http.StatusForbidden}; !slices.Equal(statuses, want) {
		t.Fatalf("responses %v, want %v", statuses, want)
	}
	got := e.A.Receipts()
	t.Logf("declared length with chunked framing: responses %v, %d receipts", statuses, len(got)-2)
	if len(got) > 3 || len(got) == 3 && (got[2].Body != body || got[2].Path != "/a/item" || got[2].Headers.Get("Content-Length") != "7") {
		t.Errorf("upstream received %+v after the two earlier requests", got[2:])
	}
	for _, request := range []string{
		"POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 7\r\nContent-Length: 8\r\n\r\n" + body,
		"POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + body + "\r\n0\r\n\r\n",
	} {
		before := e.A.Count()
		if status, _ := e.RawExchange(request, false); status != http.StatusBadRequest || e.A.Count() != before {
			t.Errorf("malformed framing %q: %d with %d new receipts", request, status, e.A.Count()-before)
		}
	}
	if e.B.Count()+e.C.Count() != 0 {
		t.Fatal("a body request reached another upstream")
	}
}
