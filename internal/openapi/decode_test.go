// Reading limits: a description over the size limit is refused before it is parsed.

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
