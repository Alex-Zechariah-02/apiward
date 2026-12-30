// White space that only HTTP/2 can carry: around a header value, and in a query.

package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// The upstream reads such a value without the space. A client could so miss the
// condition of a denied operation and still send the upstream its value.
func TestSpaceAroundHeaderIsRefused(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	p := e.Policy(e.A, false)
	p.Operations = append(p.Operations, policy.Operation{ID: "admin-a", API: "a", Method: http.MethodGet, Target: "/a/*", Access: "deny", Auth: "none",
		When: &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Mode", Value: "admin"}}}})
	_, h, f := serveEnforcement(e, p, pipeline.Limits{})
	server := httptest.NewUnstartedServer(h)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	for value, want := range map[string]int{
		"admin": http.StatusForbidden, " admin": http.StatusBadRequest, "admin ": http.StatusBadRequest, "\tadmin": http.StatusBadRequest,
		"a guest": http.StatusOK,
	} {
		before := len(f.handed())
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/a/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header["X-Mode"] = []string{value}
		reply, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := reply.Body.Close(); err != nil {
			t.Error(err)
		}
		if reply.ProtoMajor != 2 || reply.StatusCode != want {
			t.Errorf("X-Mode %q over HTTP/%d: %d, want %d", value, reply.ProtoMajor, reply.StatusCode, want)
		}
		handed := 0
		if want == http.StatusOK {
			handed = 1
		}
		if sent := len(f.handed()) - before; sent != handed {
			t.Errorf("X-Mode %q: %d requests reached the upstream, want %d", value, sent, handed)
		}
	}
}

// HTTP/2 carries a space in a target. The request line to the upstream would then hold a
// fourth word, and each server reads such a line in its own way.
func TestSpaceInQueryIsRefused(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	_, h, f := serveEnforcement(e, e.Policy(e.A, false), pipeline.Limits{})
	server := httptest.NewUnstartedServer(h)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	for query, want := range map[string]struct{ status, handed int }{
		"x=a%20b":      {http.StatusOK, 1},
		"x=a+b":        {http.StatusOK, 1},
		"x=a b":        {http.StatusBadRequest, 0},
		"x=1 HTTP/1.1": {http.StatusBadRequest, 0},
		" ":            {http.StatusBadRequest, 0},
	} {
		before := len(f.handed())
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/a/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.URL.RawQuery = query
		reply, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := reply.Body.Close(); err != nil {
			t.Error(err)
		}
		if sent := len(f.handed()) - before; reply.ProtoMajor != 2 || reply.StatusCode != want.status || sent != want.handed {
			t.Errorf("query %q over HTTP/%d: %d, %d requests reached the upstream; want %d and %d", query, reply.ProtoMajor, reply.StatusCode, sent, want.status, want.handed)
		}
	}
}
