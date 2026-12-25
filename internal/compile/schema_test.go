// The exported JSON Schema keyword subset.

package compile

import (
	"errors"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestSchemaKeyword(t *testing.T) {
	cases := []struct {
		keyword   string
		supported bool
	}{
		{"type", true},
		{"enum", true},
		{"properties", true},
		{"required", true},
		{"additionalProperties", true},
		{"minLength", true},
		{"maxLength", true},
		{"minimum", true},
		{"maximum", true},
		{"items", true},
		{"minItems", true},
		{"maxItems", true},
		{"$ref", false},
		{"format", false},
		{"maxProperties", false},
		{"pattern", false},
	}
	for _, c := range cases {
		if got := SchemaKeyword(c.keyword); got != c.supported {
			t.Errorf("SchemaKeyword(%q) = %v, want %v", c.keyword, got, c.supported)
		}
	}
}

// A header schema with several faults always names the first header by name,
// not the one that the map gives first.
func TestHeaderFaultStable(t *testing.T) {
	t.Parallel()
	number := map[string]any{"type": "integer"}
	root := map[string]any{"properties": map[string]any{"Accept": number, "Range": number, "Via": number, "X-Trace": number}}
	for range 50 {
		err := checkHeaderSchema(root, "headers")
		if fault, ok := errors.AsType[*policy.PolicyError](err); !ok || fault.Field != "headers.properties.Accept.type" {
			t.Fatalf("got %v, want a fault at headers.properties.Accept.type", err)
		}
	}
}
