// Error replies and response status recording.

package pipeline

import (
	"net/http"
	"strconv"
)

// writeError answers a data-plane refusal; its JSON body is never sniffed
// as another type. The body is appended directly, without a map or an
// encoder: code is one of the gateway's own error words and requestID hex,
// so neither needs escaping beyond a quote.
func writeError(w http.ResponseWriter, status int, code, requestID string) {
	header := w.Header()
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

// statusRecorder notes the final status the forwarder wrote, while passing
// everything through unchanged.
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusRecorder) WriteHeader(status int) {
	// Informational (1xx) responses precede the final status.
	if !s.wrote && status >= http.StatusOK {
		s.status, s.wrote = status, true
	}
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusRecorder) Write(data []byte) (int, error) {
	if !s.wrote {
		s.status, s.wrote = http.StatusOK, true
	}
	return s.ResponseWriter.Write(data)
}

// Unwrap lets http.ResponseController reach the underlying writer, so a
// forwarder can flush a streamed response through the recorder.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

var _ http.Handler = (*Handler)(nil)

// RetrySoon tells the client of a refusal that frees up within a moment to
// try again in one second.
func RetrySoon(w http.ResponseWriter) { w.Header().Set("Retry-After", "1") }
