// Reading limits and internal reference resolution: size, format and RFC 6901 fragment rules.

package openapi

import (
	"fmt"
	"strings"
	"testing"
)

// TestDecodeLimit refuses a description over 1 MiB, naming the limit.
func TestDecodeLimit(t *testing.T) {
	data := []byte(`{"openapi": "3.1.0", "pad": "` + strings.Repeat("a", MaxSpecBytes) + `"}`)
	if _, err := decode(data, JSON); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("larger than %d MiB", MaxSpecBytes>>20)) {
		t.Fatalf("error %v", err)
	}
}

// TestDecodeRefusesUnknownFormat reads only the formats it names: any other
// is refused, never read as JSON.
func TestDecodeRefusesUnknownFormat(t *testing.T) {
	if _, err := decode([]byte(`{"openapi": "3.1.0"}`), Format("xml")); err == nil {
		t.Fatal("an unknown format was decoded")
	}
}

func TestResolveFragment(t *testing.T) {
	root := map[string]any{"components": map[string]any{"schemas": map[string]any{
		"a/b": "slash", "percent%key": "percent", "list": []any{"zero", "one"},
	}}}
	cases := []struct {
		ref   string
		want  any
		valid bool
	}{
		{"#/components/schemas/a~1b", "slash", true},
		{"#/components/schemas/percent%25key", "percent", true},
		{"#/components/schemas/list/0", "zero", true},
		{"#/components/schemas/list/1", "one", true},
		{"#/components/schemas/list/01", nil, false},
		{"#/components/schemas/list/+0", nil, false},
		{"#/components/schemas/list/-0", nil, false},
		{"#/components/schemas/list/%2B0", nil, false},
		{"#/components/schemas/list/%", nil, false},
	}
	for _, c := range cases {
		_, got, refused := resolve(root, c.ref, "#/test")
		if c.valid {
			if refused != nil || got != c.want {
				t.Errorf("%s: got %v, refusal %v; want %v", c.ref, got, refused, c.want)
			}
		} else if refused == nil {
			t.Errorf("%s: got %v without a refusal", c.ref, got)
		}
	}
}
