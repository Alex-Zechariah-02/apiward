// The answers the gateway gives against the ones an exported description lists.

package gateway

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/openapi"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// answers is the part of an exported description this test reads.
type answers struct {
	Paths map[string]map[string]struct {
		Responses map[string]struct {
			Content map[string]struct {
				Schema struct {
					Required   []string `json:"required"`
					Properties map[string]struct {
						Type string `json:"type"`
					} `json:"properties"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"responses"`
	} `json:"paths"`
}

// Every answer of the gateway's own is in the exported description of the
// operation, with its media type and exactly its members.
func TestExportDescribesRefusals(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	p := e.Policy(e.A, false)
	limited := storetest.Rate(1, 60)
	limited.Key = compile.RateKeyAddress
	p.Operations = append(p.Operations,
		policy.Operation{ID: "signed", API: "a", Method: "GET", Target: "/a/signed", Access: "allow", Auth: "required"},
		policy.Operation{ID: "shut", API: "a", Method: "GET", Target: "/a/shut", Access: "deny", Auth: "none"},
		policy.Operation{ID: "limited", API: "a", Method: "GET", Target: "/a/limited", Access: "allow", Auth: "none", Rate: limited},
		policy.Operation{ID: "broken", API: "a", Method: "GET", Target: "/a/broken", Access: "allow", Auth: "none"})
	document, _, err := openapi.Export(p, openapi.ExportOptions{API: "a"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var described answers
	if err := json.Unmarshal(encoded, &described); err != nil {
		t.Fatal(err)
	}
	_, _, f := serveEnforcement(e, p, pipeline.Limits{})
	f.setRespond(func(w http.ResponseWriter, r *http.Request) error {
		if r.URL.Path == "/a/broken" {
			panic("forwarder failure")
		}
		w.WriteHeader(http.StatusOK)
		return nil
	})
	if status, body := e.Get("/a/limited"); status != http.StatusOK {
		t.Fatalf("first limited request: %d (%s)", status, body)
	}
	for _, c := range []struct {
		status                          int
		method, path, contentType, body string
	}{
		{http.StatusBadRequest, "POST", "/a/item", "application/json", "[]"},
		{http.StatusUnauthorized, "GET", "/a/signed", "", ""},
		{http.StatusForbidden, "GET", "/a/shut", "", ""},
		{http.StatusRequestEntityTooLarge, "POST", "/a/item", "application/json", gatewaytest.SizedBody("", 1025)},
		{http.StatusUnsupportedMediaType, "POST", "/a/item", "text/plain", "x"},
		{http.StatusTooManyRequests, "GET", "/a/limited", "", ""},
		{http.StatusInternalServerError, "GET", "/a/broken", "", ""},
	} {
		reply, body := e.Exchange(c.method, c.path, c.contentType, c.body)
		if reply.StatusCode != c.status {
			t.Errorf("%s %s: status %d (%s), want %d", c.method, c.path, reply.StatusCode, body, c.status)
			continue
		}
		operation := described.Paths[c.path][strings.ToLower(c.method)]
		content, ok := operation.Responses[strconv.Itoa(c.status)].Content[reply.Header.Get("Content-Type")]
		if !ok {
			t.Errorf("%s %s: the description has no %d answer of type %q", c.method, c.path, c.status, reply.Header.Get("Content-Type"))
			continue
		}
		var members map[string]string
		if err := json.Unmarshal([]byte(body), &members); err != nil {
			t.Errorf("%s %s: body %s: %v", c.method, c.path, body, err)
			continue
		}
		got := slices.Sorted(maps.Keys(members))
		if !slices.Equal(got, slices.Sorted(maps.Keys(content.Schema.Properties))) || !slices.Equal(got, slices.Sorted(slices.Values(content.Schema.Required))) {
			t.Errorf("%s %s: answer has members %v, the description %+v", c.method, c.path, got, content.Schema)
		}
		for name, property := range content.Schema.Properties {
			if property.Type != "string" {
				t.Errorf("%s %s: %s is described as %q, the answer is text", c.method, c.path, name, property.Type)
			}
		}
	}
}
