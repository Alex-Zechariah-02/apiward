// Request body reading and validation against the captured rule.

package pipeline

import (
	"bytes"
	"context"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// rejection is a request refused at a body or validation stage.
type rejection struct {
	status int
	code   string
	reason string
}

// turnKey is the context key of a connection's body turn.
type turnKey struct{}

// ConnContext gives a connection one turn at reading a request body, for
// http.Server.ConnContext. Bodies are read before an in-flight place is
// taken, so without it the up to 100 HTTP/2 streams of one connection could
// each hold a body of up to data.max_body_bytes at once; with it a
// connection holds at most one, as over HTTP/1.1, and a slow upload delays
// only its own connection's other uploads.
// A context that already holds a turn keeps it, so settings applied twice to
// one server still give each connection one turn.
func ConnContext(ctx context.Context, _ net.Conn) context.Context {
	if _, held := ctx.Value(turnKey{}).(chan struct{}); held {
		return ctx
	}
	return context.WithValue(ctx, turnKey{}, make(chan struct{}, 1))
}

// bufferBody reads a declared request body completely, within the global
// ceiling; readBody gives the forwarded request the bytes. It returns nil when the
// request declares no body, and a non-nil slice (possibly empty) when it
// does. The ceiling bounds the bytes read as well as the declared length: a
// chunked body, or an HTTP/2 body without a content-length field, declares
// no length, so a check of the declared length alone would let it pass.
func bufferBody(r *http.Request, maxBytes int64) ([]byte, *rejection) {
	if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		return nil, nil
	}
	// The connection's turn lets its HTTP/2 streams read one body at a time;
	// bodies already read wait for their upstream within the in-flight cap,
	// not the turn. A stream whose client goes away while waiting is refused.
	if turn, ok := r.Context().Value(turnKey{}).(chan struct{}); ok {
		select {
		case turn <- struct{}{}:
			defer func() { <-turn }()
		case <-r.Context().Done():
			return nil, &rejection{http.StatusBadRequest, compile.CodeBadRequest, reasonRead}
		}
	}
	body, err := readLimited(r.Body, maxBytes)
	if err != nil {
		return nil, &rejection{http.StatusBadRequest, compile.CodeBadRequest, reasonRead}
	}
	if int64(len(body)) > maxBytes {
		return nil, &rejection{http.StatusRequestEntityTooLarge, codeTooLarge, reasonTooLarge}
	}
	if body == nil {
		body = []byte{}
	}
	return body, nil
}

// readBody enforces the operation's body declaration on the body bufferBody
// read (nil when none was declared): no body for a bodyless operation;
// otherwise the operation's size ceiling, a JSON media type without a
// content coding and a bounded, unambiguous JSON document. The request body is replaced with the bytes
// read, so nothing unchecked can stream upstream. It returns the decoded
// document.
func readBody(r *http.Request, body []byte, rule *compile.BodyRule) (any, *rejection) {
	if rule == nil {
		if body != nil {
			return nil, &rejection{http.StatusBadRequest, compile.CodeBadRequest, "unexpected_body"}
		}
		return nil, nil
	}
	// bufferBody has already refused a body over the global ceiling.
	if int64(len(body)) > rule.MaxBytes() {
		return nil, &rejection{http.StatusRequestEntityTooLarge, codeTooLarge, reasonTooLarge}
	}
	if !IsJSONMediaType(r.Header.Values("Content-Type")) {
		return nil, &rejection{http.StatusUnsupportedMediaType, "unsupported_media_type", "media_type"}
	}
	if !identityCoded(r.Header.Values("Content-Encoding")) {
		return nil, &rejection{http.StatusUnsupportedMediaType, "unsupported_media_type", "content_encoding"}
	}
	document, reason := policy.DecodeBounded(body, policy.MaxJSONDepth, policy.BodyValues(rule.MaxBytes()))
	if reason != "" {
		return nil, &rejection{http.StatusBadRequest, compile.CodeBadRequest, reason}
	}

	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return document, nil
}

// readLimited reads at most maxBytes+1 bytes, growing the buffer as bytes
// arrive so a declared Content-Length never reserves memory before the
// payload is sent. The configuration bounds the ceiling (data.max_body_bytes,
// at most policy.MaxBodyLimit), so maxBytes+1 cannot overflow.
func readLimited(body io.Reader, maxBytes int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(body, maxBytes+1))
}

// identityCoded accepts no Content-Encoding field or one naming only
// identity: the body is checked as the bytes received, so a coded one would
// be checked as something other than what the upstream decodes (RFC 9110
// section 15.5.16).
func identityCoded(fields []string) bool {
	return len(fields) == 0 || len(fields) == 1 && strings.EqualFold(strings.TrimSpace(fields[0]), "identity")
}

// IsJSONMediaType accepts exactly one Content-Type field naming
// application/json, optionally with the parameter charset=utf-8.
func IsJSONMediaType(fields []string) bool {
	if len(fields) != 1 {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(fields[0])
	if err != nil || mediaType != "application/json" {
		return false
	}
	for name, value := range params {
		if name != "charset" || !strings.EqualFold(value, "utf-8") {
			return false
		}
	}
	return true
}

// ValidateRequest checks the declared request headers and the decoded body
// against the operation's schemas. It returns the rejection reason, or "".
// Library error text can quote the input, so it is never returned.
func ValidateRequest(header http.Header, document any, r *compile.Rule) string {
	// The proxy removes every field named in Connection, so a validated field
	// named there would not reach the upstream as it was checked: a declared
	// header, or the media type of a validated body. Such a request is refused
	// rather than forwarded without it.
	for _, name := range connectionNames(header) {
		validatedHeader := r.Headers() != nil && r.Headers().Declares(name)
		validatedMediaType := r.Body() != nil && name == "Content-Type"
		if validatedHeader || validatedMediaType {
			return "connection_nominated"
		}
	}
	if r.Headers() != nil {
		declared := map[string]any{}
		for name := range r.Headers().Names() {
			values := header.Values(name)
			if len(values) > 1 {
				return "repeated_header"
			}
			if len(values) == 1 {
				declared[name] = values[0]
			}
		}
		if r.Headers().Validate(declared) != nil {
			return "header_mismatch"
		}
	}
	if r.Body() != nil && r.Body().Validate(document) != nil {
		return "schema_mismatch"
	}
	return ""
}
