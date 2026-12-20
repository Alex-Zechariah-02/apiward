// The shared log conformance list (testdata/logconformance.json) run
// against this log's rotated names, file listing order and packed headers;
// Fetch's security log runs the same list and must agree on every case.

package audit

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

// conformance is the shared list decoded; unknown keys are refused so a new
// case is never silently skipped.
type conformance struct {
	About  string `json:"about"`
	Active string `json:"active"`
	Names  []struct {
		At   time.Time `json:"at"`
		Name string    `json:"name"`
	} `json:"rotated_names"`
	Parsed []struct {
		Name    string    `json:"name"`
		Rotated bool      `json:"rotated"`
		Time    time.Time `json:"time"`
		Packed  bool      `json:"packed"`
		Number  int       `json:"number"`
	} `json:"parsed_names"`
	Listed struct {
		Files       []string            `json:"files"`
		OldestFirst map[string][]string `json:"oldest_first"`
		WhyTwo      string              `json:"why_two_orders"`
	} `json:"listed_names"`
	Pack struct {
		Name    string `json:"name"`
		Content string `json:"content"`
		Comment string `json:"comment"`
	} `json:"pack"`
	Headers []struct {
		Comment  string    `json:"comment"`
		Accepted bool      `json:"accepted"`
		First    time.Time `json:"first"`
		Last     time.Time `json:"last"`
		SHA256   string    `json:"sha256"`
		Bytes    int64     `json:"bytes"`
		Why      string    `json:"why"`
	} `json:"header_reads"`
	Scenarios []struct {
		ID   string `json:"id"`
		Rule string `json:"rule"`
	} `json:"scenarios"`
}

func loadConformance(t *testing.T) conformance {
	t.Helper()
	file, err := os.Open(filepath.Join("testdata", "logconformance.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var c conformance
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

// rotatedName writes each listed name, parseRotated reads it back, and the
// listing order keeps earlier-version numbers in the gateway order (.1 oldest).
func TestConformanceRotatedNames(t *testing.T) {
	t.Parallel()
	c := loadConformance(t)
	for _, tc := range c.Names {
		if name := rotatedName(c.Active, tc.At); name != tc.Name {
			t.Errorf("rotatedName(%q, %s) = %q, want %q", c.Active, tc.At, name, tc.Name)
		}
	}
	ext := filepath.Ext(c.Active)
	for _, tc := range c.Parsed {
		f, ok := parseRotated(tc.Name, c.Active, ext)
		if ok != tc.Rotated {
			t.Errorf("parseRotated(%q) ok = %v, want %v", tc.Name, ok, tc.Rotated)
			continue
		}
		if !ok {
			continue
		}
		if f.Packed != tc.Packed || f.Number != tc.Number || !f.Rotated.Equal(tc.Time) {
			t.Errorf("parseRotated(%q) = {Packed:%v Number:%d Rotated:%s}, want {Packed:%v Number:%d Rotated:%s}",
				tc.Name, f.Packed, f.Number, f.Rotated, tc.Packed, tc.Number, tc.Time)
		}
	}
	dir := t.TempDir()
	for _, name := range c.Listed.Files {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := RotatedFiles(filepath.Join(dir, c.Active), "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	if want := c.Listed.OldestFirst["apiward"]; !slices.Equal(names, want) {
		t.Errorf("rotated files listed %v, want %v", names, want)
	}
}

// pack writes the listed name and description into the gzip header, and
// ReadPacked accepts or refuses each listed comment.
func TestConformancePackHeader(t *testing.T) {
	t.Parallel()
	c := loadConformance(t)
	dir := t.TempDir()
	src := filepath.Join(dir, c.Pack.Name)
	if err := os.WriteFile(src, []byte(c.Pack.Content), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := pack(src, archive, 1<<30); err != nil {
		t.Fatal(err)
	}
	gz, err := os.Open(filepath.Join(archive, c.Pack.Name+packedSuffix))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(gz)
	if err != nil {
		t.Fatal(err)
	}
	if zr.Name != c.Pack.Name || zr.Comment != c.Pack.Comment {
		t.Errorf("packed header = {%q %q}, want {%q %q}", zr.Name, zr.Comment, c.Pack.Name, c.Pack.Comment)
	}
	if err := errors.Join(zr.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	for i, tc := range c.Headers {
		path := filepath.Join(dir, "header-case.gz")
		out, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		zw := gzip.NewWriter(out)
		zw.Comment = tc.Comment
		if _, err := zw.Write([]byte("{}\n")); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(zw.Close(), out.Close()); err != nil {
			t.Fatal(err)
		}
		p, err := ReadPacked(path)
		if !tc.Accepted {
			if err == nil {
				t.Errorf("case %d (%s): header accepted, want refusal", i, tc.Why)
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d: ReadPacked(%q) refused: %v", i, tc.Comment, err)
			continue
		}
		if !p.First.Equal(tc.First) || !p.Last.Equal(tc.Last) || p.Digest != tc.SHA256 || p.Bytes != tc.Bytes {
			t.Errorf("case %d: header = {%s %s %s %d}, want {%s %s %s %d}",
				i, p.First, p.Last, p.Digest, p.Bytes, tc.First, tc.Last, tc.SHA256, tc.Bytes)
		}
	}
}

// The list is shared with Fetch's security log: the two copies of it must
// stay identical, and CI and the test gate place the Fetch checkout beside
// the gateway's.
func TestConformanceListIsShared(t *testing.T) {
	t.Parallel()
	paths := []string{
		filepath.Join("testdata", "logconformance.json"),
		filepath.Join("..", "..", "..", "fetch", "internal", "guard", "testdata", "logconformance.json"),
	}
	var lists [2]any
	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if err := json.Unmarshal(data, &lists[i]); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	if !reflect.DeepEqual(lists[0], lists[1]) {
		t.Errorf("%s and %s differ", paths[0], paths[1])
	}
}
