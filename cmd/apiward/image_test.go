// The container image carries the licence texts, so a copy of the image alone
// still holds them.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImageHoldsTheLicences(t *testing.T) {
	t.Parallel()
	for file, line := range map[string]string{
		"Dockerfile":    "COPY LICENSE NOTICE THIRD_PARTY_NOTICES /licenses/",
		".dockerignore": "!LICENSE\n!NOTICE\n!THIRD_PARTY_NOTICES",
	} {
		data, err := os.ReadFile(filepath.Join("..", "..", file))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "\n"+line+"\n") {
			t.Errorf("%s has no line %q", file, line)
		}
	}
}
