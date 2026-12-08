// Export size tests: the written bytes, not the compact encoding, decide the size refusal.

package openapi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The written bytes are measured: compact JSON exactly at the limit indents over it.
func TestExportWrittenSize(t *testing.T) {
	document := map[string]any{"openapi": "3.1.0", "info": map[string]any{"title": "t", "version": "1"}, "paths": map[string]any{}, "pad": ""}
	compact, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	document["pad"] = strings.Repeat("x", MaxSpecBytes-len(compact))
	compact, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if len(compact) != MaxSpecBytes {
		t.Fatalf("compact %d bytes, want %d", len(compact), MaxSpecBytes)
	}
	written, err := encode(document, JSON)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) <= MaxSpecBytes {
		t.Fatalf("written %d bytes, want over %d", len(written), MaxSpecBytes)
	}
	if err := fits(written, JSON); !errors.Is(err, errSpecSize) {
		t.Fatalf("error %v, want the written size refusal", err)
	}
}
