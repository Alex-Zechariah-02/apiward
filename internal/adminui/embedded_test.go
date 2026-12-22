//go:build embedui

// The release build carries the whole Dashboard build.

package adminui

import (
	"compress/gzip"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"testing"
)

// TestEmbeddedFiles proves the embedui build embeds the copied build: its
// page and every asset the page names, as the file or as its gzip copy.
func TestEmbeddedFiles(t *testing.T) {
	page, err := fs.ReadFile(Files, "index.html")
	if err != nil {
		t.Fatalf("no embedded index.html: %v", err)
	}
	assets := regexp.MustCompile(`(?:src|href)="/(assets/[^"]+)"`).FindAllSubmatch(page, -1)
	if len(assets) == 0 {
		t.Fatal("the embedded page names no assets")
	}
	for _, asset := range assets {
		name := string(asset[1])
		if _, err := fs.Stat(Files, name); err == nil {
			continue
		}
		if _, err := fs.Stat(Files, name+".gz"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// inflate fails t unless the embedded gzip copy name reads to its end.
func inflate(t *testing.T, name string) {
	t.Helper()
	packed, err := Files.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer packed.Close()
	reader, err := gzip.NewReader(packed)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if n, err := io.Copy(io.Discard, reader); err != nil || n == 0 {
		t.Errorf("%s: %d bytes inflated, error %v", name, n, err)
	}
}

// TestEmbeddedAssetsHaveTypes proves the gateway serves every asset the build
// holds: each one, plain or as its gzip copy, has a content type in Type. A
// script or style sheet is embedded only as a gzip copy that inflates.
func TestEmbeddedAssetsHaveTypes(t *testing.T) {
	found := 0
	err := fs.WalkDir(Files, "assets", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		found++
		if Type(path.Ext(strings.TrimSuffix(name, ".gz"))) == "" {
			t.Errorf("%s: the gateway serves no content type for it", name)
		}
		if kind := Type(path.Ext(name)); strings.HasPrefix(kind, "text/") {
			t.Errorf("%s: %s is embedded without its gzip copy in place of it", name, kind)
		}
		if path.Ext(name) == ".gz" {
			inflate(t, name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Fatal("the embedded build holds no assets")
	}
}
