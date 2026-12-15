// Request bodies tests send through the data plane, sized or chunked, and
// the refusal a body over its size ceiling draws.

package gatewaytest

import (
	"fmt"
	"strings"
)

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
	var head strings.Builder
	head.WriteString("POST " + path + " HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\n")
	for i := 0; i+1 < len(header); i += 2 {
		head.WriteString(header[i] + ": " + header[i+1] + "\r\n")
	}
	if framing == "declared" {
		return e.RawExchange(fmt.Sprintf("%sContent-Length: %d\r\n\r\n%s", head.String(), len(body), body), false)
	}
	// Chunks of 4096 split a larger body into several frames rather than one.
	return e.RawExchange(head.String()+"Transfer-Encoding: chunked\r\n\r\n"+ChunkedBody(body, 4096), false)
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
