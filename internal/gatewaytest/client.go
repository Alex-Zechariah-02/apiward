// Data-plane requests to a deployment, well-formed or raw on one
// connection, the bodies they carry, and small JSON helpers.

package gatewaytest

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// Get sends a GET to the data plane and returns its status and body.
func (e *Env) Get(path string, header ...string) (int, string) {
	return e.Request(http.MethodGet, path, "", "", header...)
}

// Request sends one data-plane request and returns its status and body.
func (e *Env) Request(method, path, contentType, body string, header ...string) (int, string) {
	e.T.Helper()
	resp, data := e.Exchange(method, path, contentType, body, header...)
	return resp.StatusCode, data
}

// Exchange sends one request to the data plane and returns the response,
// whose body has been read into the returned string.
func (e *Env) Exchange(method, path, contentType, body string, header ...string) (*http.Response, string) {
	e.T.Helper()
	req, err := http.NewRequest(method, "http://"+e.DataAddr+path, strings.NewReader(body))
	if err != nil {
		e.T.Fatal(err)
	}
	if body == "" {
		req.Body = http.NoBody
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	// A new connection per request keeps pooled connection state out of a test.
	// Thirty seconds for the whole exchange stops a gateway that never answers.
	// A redirect is returned as the gateway's answer, never followed, so a
	// test never asserts on a response from another address.
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		e.T.Fatalf("%s %s: %v", method, path, err)
	}
	defer closeChecked(e.T, resp.Body)
	return resp, readBody(e.T, resp.Body)
}

// readBody reads a whole response body and fails the test when the body
// ends early, so a cut body never reaches an assertion as a complete one.
func readBody(t *testing.T, body io.Reader) string {
	t.Helper()
	data, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("reading the response body: %v", err)
	}
	return string(data)
}

// closeChecked fails the test on a Close error other than a connection
// already closed: an exchange that ends both body and conn reports the
// second close as net.ErrClosed, which is not a defect.
func closeChecked(t testing.TB, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close: %v", err)
	}
}

// Raw sends bytes exactly as given, bypassing client-side normalisation.
func (e *Env) Raw(request string) (int, string) {
	e.T.Helper()
	resp, data := e.RawResponse(request)
	return resp.StatusCode, data
}

// RawResponse is raw returning the whole response, whose body has been read
// into the returned string.
func (e *Env) RawResponse(request string) (*http.Response, string) {
	e.T.Helper()
	resp, conn := e.rawReply(request)
	defer closeChecked(e.T, conn)
	defer closeChecked(e.T, resp.Body)
	return resp, readBody(e.T, resp.Body)
}

// RawStatus sends bytes exactly as given and returns only the reply's status,
// leaving its body unread: net/http answers a request it refused before
// reading it whole and then closes, so the connection may be reset before
// that body arrives.
func (e *Env) RawStatus(request string) int {
	e.T.Helper()
	resp, conn := e.rawReply(request)
	defer closeChecked(e.T, resp.Body)
	defer closeChecked(e.T, conn)
	return resp.StatusCode
}

// rawReply writes request on a new connection and reads the reply's status
// and headers; the caller closes the connection.
func (e *Env) rawReply(request string) (*http.Response, net.Conn) {
	e.T.Helper()
	// A gateway that is not listening is given 5 s, so the test does not hang on the dial.
	conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
	if err != nil {
		e.T.Fatal(err)
	}
	// A gateway that stalls mid-request cannot hold the test past 30 s.
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		err = errors.Join(err, conn.Close())
		e.T.Fatal(err)
	}
	if _, err := io.WriteString(conn, request); err != nil {
		closeChecked(e.T, conn)
		e.T.Fatal(err)
	}
	// The reply is read as an answer to the method sent, so a HEAD answer
	// is read without a body.
	method, _, _ := strings.Cut(request, " ")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		closeChecked(e.T, conn)
		e.T.Fatalf("reading response to %q: %v", requestLine(request), err)
	}
	return resp, conn
}

// AnyObject is a body schema that accepts any JSON object.
const AnyObject = `{"type":"object","additionalProperties":true}`

// JSONBody declares a JSON body with the given size limit and schema.
func JSONBody(maxBytes int64, schema string) *policy.BodyRule {
	return &policy.BodyRule{MaxBytes: maxBytes, Schema: json.RawMessage(schema)}
}

// MustJSON encodes v, panicking if it cannot be encoded.
func MustJSON(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

// FileSHA256 is the hex SHA-256 of a file's content.
func FileSHA256(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// OpenResponse sends request byte for byte and reads the response head,
// leaving the body to the caller. The connection closes when the test ends.
func (e *Env) OpenResponse(request string) (*http.Response, net.Conn) {
	e.T.Helper()
	// A gateway that is not listening is given 5 s, so the test does not hang on the dial.
	conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
	if err != nil {
		e.T.Fatal(err)
	}
	e.T.Cleanup(func() { closeChecked(e.T, conn) })
	// A gateway that stalls mid-request cannot hold the test past 30 s.
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		e.T.Fatal(err)
	}
	if _, err := io.WriteString(conn, request); err != nil {
		e.T.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		e.T.Fatalf("reading the response to %q: %v", requestLine(request), err)
	}
	return resp, conn
}

// SizedBody returns a JSON object of exactly size bytes whose only member
// starts with tag, so that concurrent bodies can be told apart.
func SizedBody(tag string, size int) string {
	if size < len(tag)+8 {
		panic(fmt.Sprintf("SizedBody: size %d is under the minimum %d for tag %q", size, len(tag)+8, tag))
	}
	return `{"p":"` + tag + strings.Repeat("x", size-8-len(tag)) + `"}`
}

// ChunkedBody encodes body in chunks of at most size bytes, followed by the
// last chunk.
func ChunkedBody(body string, size int) string {
	if size < 1 {
		panic(fmt.Sprintf("ChunkedBody: chunk size %d is not positive", size))
	}
	var b strings.Builder
	for len(body) > 0 {
		n := min(size, len(body))
		fmt.Fprintf(&b, "%x\r\n%s\r\n", n, body[:n])
		body = body[n:]
	}
	b.WriteString("0\r\n\r\n")
	return b.String()
}

// SendBody posts a JSON body to path with the named framing and returns the
// status and reply. "declared" and "chunked" are HTTP/1.1 requests written
// byte for byte, the chunked body in chunks of at most 4096 bytes. header
// holds name/value pairs.
func (e *Env) SendBody(framing, path, body string, header ...string) (int, string) {
	e.T.Helper()
	head := "POST " + path + " HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\n"
	for i := 0; i+1 < len(header); i += 2 {
		head += header[i] + ": " + header[i+1] + "\r\n"
	}
	if framing == "declared" {
		return e.RawExchange(fmt.Sprintf("%sContent-Length: %d\r\n\r\n%s", head, len(body), body), false)
	}
	// Chunks of 4096 split a larger body into several frames rather than one.
	return e.RawExchange(head+"Transfer-Encoding: chunked\r\n\r\n"+ChunkedBody(body, 4096), false)
}

// SizeRefusal returns the stage and reason expected when a body one byte over
// the effective ceiling is refused: a body above the global ceiling, declared
// or counted as it is read, is refused at ingress, before any policy work;
// one above only the operation's ceiling when the operation's body is checked.
func SizeRefusal(size, global int) (string, string) {
	if size > global {
		return "INGRESS", "too_large"
	}
	return "BODY", "too_large"
}

// RawExchange sends a request exactly as given and returns the status and
// body of the reply. With halfClose the client then closes its sending side,
// so a body shorter than its declared length ends early. A reply that cannot
// be read, or whose body ends early, returns status 0 and the error.
func (e *Env) RawExchange(request string, halfClose bool) (int, string) {
	e.T.Helper()
	// A gateway that is not listening is given 5 s, so the test does not hang on the dial.
	conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
	if err != nil {
		e.T.Fatal(err)
	}
	defer closeChecked(e.T, conn)
	// A gateway that stalls mid-request cannot hold the test past 30 s.
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		e.T.Fatal(err)
	}
	if _, err := io.WriteString(conn, request); err != nil {
		e.T.Fatal(err)
	}
	if halfClose {
		tcpConn, ok := conn.(*net.TCPConn)
		if !ok {
			e.T.Fatalf("half-close requires a TCP connection, got %T", conn)
		}
		if err := tcpConn.CloseWrite(); err != nil {
			e.T.Fatalf("closing the request's sending side: %v", err)
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, err.Error()
	}
	defer closeChecked(e.T, resp.Body)
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err.Error()
	}
	return resp.StatusCode, string(data)
}

// requestLine is the first line of a raw request, for failure messages: the
// headers after it can carry the test's tokens and cookies.
func requestLine(request string) string {
	line, _, _ := strings.Cut(request, "\r\n")
	return line
}
