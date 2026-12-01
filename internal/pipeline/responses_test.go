// WriteJSON encodes before it commits a status, so a value that cannot be
// encoded never leaves a success status on the wire.

package pipeline

import (
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
)

// statusWatch records whether a status was written.
type statusWatch struct {
	*httptest.ResponseRecorder
	wrote bool
}

func (s *statusWatch) WriteHeader(status int) {
	s.wrote = true
	s.ResponseRecorder.WriteHeader(status)
}

func TestWriteJSONEncodesBeforeStatus(t *testing.T) {
	w := &statusWatch{ResponseRecorder: httptest.NewRecorder()}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("an unencodable value was answered")
			}
		}()
		WriteJSON(w, http.StatusOK, math.NaN())
	}()
	if w.wrote {
		t.Fatal("a status was committed before the value failed to encode")
	}
}
