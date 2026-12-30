// Error replies, and what every forwarded response passes through.

package pipeline

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// refer makes requestID the response's only correlation reference. The
// reverse proxy clears every header once it has passed on an informational
// response, so the reference is set again for each status written.
func refer(header http.Header, requestID string) {
	if set := header[compile.RequestIDHeader]; len(set) != 1 || set[0] != requestID {
		header.Set(compile.RequestIDHeader, requestID)
	}
}

// Unavailable refuses a request that arrives once the pipeline takes no
// more, whose security log is closing: nothing records it.
func Unavailable(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, compile.CodeUnavailable.String(), audit.NewRequestID())
}

// writeError answers a data-plane refusal; its JSON body is never sniffed
// as another type. The body is appended directly, without a map or an
// encoder: code is one of the gateway's own error words and requestID hex,
// so neither needs escaping beyond a quote.
func writeError(w http.ResponseWriter, status int, code, requestID string) {
	header := w.Header()
	refer(header, requestID)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-store")
	body := make([]byte, 0, 64+len(code)+len(requestID))
	body = append(body, `{"error":`...)
	body = strconv.AppendQuote(body, code)
	body = append(body, `,"request_id":`...)
	body = strconv.AppendQuote(body, requestID)
	body = append(body, "}\n"...)
	w.WriteHeader(status)
	// #nosec G705 -- a JSON body of quoted values, sent as application/json with nosniff
	if _, err := w.Write(body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// statusRecorder notes the final status the forwarder wrote. It removes the
// upstream headers the API's response rule names, before the gateway adds
// its own, and the fields that only the gateway may set.
type statusRecorder struct {
	http.ResponseWriter
	response  *compile.ResponseRule // nil: the API has none
	requestID string
	status    int
	wrote     bool
}

func (s *statusRecorder) WriteHeader(status int) {
	// Informational (1xx) responses precede the final status.
	if !s.wrote && status >= http.StatusOK {
		s.status, s.wrote = status, true
	}
	s.own()
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusRecorder) Write(data []byte) (int, error) {
	if !s.wrote {
		s.WriteHeader(http.StatusOK)
	}
	return s.ResponseWriter.Write(data)
}

// own deletes the upstream fields that the API's response rule names and its
// copies of the fields that only the gateway may set, so an upstream cannot
// speak for it or hand an assertion to the client, and keeps the gateway's reference. After the body the header map holds the
// trailers, and an embedding program may still read the reference from it.
func (s *statusRecorder) own() {
	header := s.Header()
	if s.response != nil {
		s.response.Strip(header)
	}
	for name := range header {
		if name != compile.RequestIDHeader && compile.IsGatewayHeader(strings.TrimPrefix(name, http.TrailerPrefix)) {
			delete(header, name)
		}
	}
	refer(header, s.requestID)
}

// Unwrap lets http.ResponseController reach the underlying writer, so a
// forwarder can flush a streamed response through the recorder.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

var _ http.Handler = (*Handler)(nil)

// RetrySoon tells the client of a refusal that frees up within a moment to
// try again in one second.
func RetrySoon(w http.ResponseWriter) { w.Header().Set("Retry-After", "1") }
