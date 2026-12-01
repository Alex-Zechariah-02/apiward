// Client inputs read in full: every Accept-Encoding field line of a
// Dashboard request, and configuration references written with JSON escapes.

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestDashboardEncodingLines(t *testing.T) {
	t.Parallel()
	packed := gzipped(t, "console.log('packed')")
	files := fstest.MapFS{"assets/packed.js.gz": {Data: []byte(packed)}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/assets/packed.js", nil)
	r.SetPathValue("file", "packed.js")
	r.Header["Accept-Encoding"] = []string{"identity", "gzip"}
	dashboard(files).ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != packed || w.Header().Get("Content-Encoding") != "gzip" {
		t.Errorf("two encoding lines: %d %q %q", w.Code, w.Body.String(), w.Header().Get("Content-Encoding"))
	}
}

func TestEscapedConfigReference(t *testing.T) {
	// Serial: sets APIWARD_TEST_ESCAPED for the whole process.
	t.Setenv("APIWARD_TEST_ESCAPED", "resolved")
	data, err := resolveReferences([]byte(`{"value":"\u0024{APIWARD_TEST_ESCAPED}"}`))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]string
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if document["value"] != "resolved" {
		t.Errorf("escaped reference resolved to %q", document["value"])
	}
}
