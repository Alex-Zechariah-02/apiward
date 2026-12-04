// The exported JSON Schema keyword subset.

package compile

import "testing"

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
