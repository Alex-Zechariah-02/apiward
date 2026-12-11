// Tests of compressed files: a reader at any offset returns the original
// content across block boundaries and stays correct after a damaged member
// and under parallel reads; verification reports an archived file whose
// content was changed and one that is missing.

package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPackedReadsAtOffsets(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "audit-2026-11-20T01-00-00.000.log")
	var content bytes.Buffer
	for i := 0; content.Len() < 3*blockSize+blockSize/2; i++ {
		fmt.Fprintf(&content, `{"time":"2026-11-20T01:00:%02d.%06dZ","seq":%d,"kind":"request.forwarded","pad":"%d"}`+"\n", i%60, i, i, rand.Uint64())
	}
	if err := os.WriteFile(src, content.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := pack(src, dir, unboundedArchive)
	if err != nil {
		t.Fatal(err)
	}
	gz := src + packedSuffix
	reader, err := OpenLog(gz)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if end, err := reader.End(); err != nil || end != int64(content.Len()) || e.Bytes != end {
		t.Fatalf("end %d, described %d, want %d (%v)", end, e.Bytes, content.Len(), err)
	}
	for _, at := range []int64{0, blockSize - 7, blockSize, 2*blockSize - 1, int64(content.Len()) - 100} {
		got := make([]byte, 64)
		n, err := reader.ReadAt(got, at)
		want := content.Bytes()[at:min(at+64, int64(content.Len()))]
		if (err != nil && !errors.Is(err, io.EOF)) || !bytes.Equal(got[:n], want) {
			t.Fatalf("at %d: %q, want %q (%v)", at, got[:n], want, err)
		}
	}
	// Any gzip reader reads the members as one stream.
	data, err := os.ReadFile(gz)
	if err != nil {
		t.Fatal(err)
	} else if zr, err := gzip.NewReader(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	} else if all, err := io.ReadAll(zr); err != nil || !bytes.Equal(all, content.Bytes()) {
		t.Fatalf("stream read differs (%v)", err)
	}
}

func TestPackedReadAfterDamagedBlock(t *testing.T) {
	var packed bytes.Buffer
	content := bytes.Repeat([]byte{'x'}, blockSize+1)
	if _, err := writeBlocks(&packed, bytes.NewReader(content), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log"+packedSuffix)
	if err := os.WriteFile(path, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenLog(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close %s: %v", path, err)
		}
	})
	off := int64(0)
	want := content[:64]
	got := make([]byte, len(want))
	n, err := reader.ReadAt(got, off)
	if err != nil || !bytes.Equal(got[:n], want) {
		t.Fatalf("offset %d: %q, want %q (%v)", off, got[:n], want, err)
	}
	packedBytes := packed.Bytes()
	first := int(binary.LittleEndian.Uint32(packedBytes[lengthAt : lengthAt+4]))
	corruptAt := first + lengthAt + 4
	if corruptAt >= len(packedBytes) {
		t.Fatalf("offset %d: outside the packed file of %d bytes", corruptAt, len(packedBytes))
	}
	packedBytes[corruptAt] = 7
	if err := os.WriteFile(path, packedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	member := int64(blockSize)
	if _, err := reader.ReadAt(make([]byte, 1), member); err == nil {
		t.Fatalf("offset %d: a damaged member read without an error", member)
	}
	type result struct {
		n   int
		err error
	}
	finished := make(chan result, 1)
	again := make([]byte, len(want))
	go func() {
		n, err := reader.ReadAt(again, off)
		finished <- result{n, err}
	}()
	select {
	case outcome := <-finished:
		if outcome.err != nil || !bytes.Equal(again[:outcome.n], want) {
			t.Fatalf("offset %d: %q, want %q (%v)", off, again[:outcome.n], want, outcome.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("offset %d: the read did not return", off)
	}
}

func TestPackedRejectsZeroSizeFirstMember(t *testing.T) {
	content := append(bytes.Repeat([]byte{'A'}, blockSize), 'B')
	var packed bytes.Buffer
	if _, err := writeBlocks(&packed, bytes.NewReader(content), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	packedBytes := packed.Bytes()
	first := int(binary.LittleEndian.Uint32(packedBytes[lengthAt : lengthAt+4]))
	binary.LittleEndian.PutUint32(packedBytes[first-4:first], 0)
	path := filepath.Join(t.TempDir(), "audit.log"+packedSuffix)
	if err := os.WriteFile(path, packedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenLog(path)
	if err == nil {
		if cerr := reader.Close(); cerr != nil {
			t.Errorf("close %s: %v", path, cerr)
		}
		t.Fatal("a zero-sized first member was accepted")
	}
}

// Covers the len(p.blocks) > 0 arm of the empty-block check.
func TestPackedRejectsZeroSizeLastMember(t *testing.T) {
	var packed bytes.Buffer
	if _, err := writeBlocks(&packed, bytes.NewReader([]byte{'A'}), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	if _, err := writeBlocks(&packed, bytes.NewReader(nil), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log"+packedSuffix)
	if err := os.WriteFile(path, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenLog(path)
	if err == nil {
		if cerr := reader.Close(); cerr != nil {
			t.Errorf("close %s: %v", path, cerr)
		}
		t.Fatal("a zero-sized last member was accepted")
	}
	if !errors.Is(err, errEmptyBlock) {
		t.Fatalf("error %q: want %q", err, "is empty")
	}
}

// Covers the empty-block check with neither arm true.
func TestPackedKeepsSingleEmptyMember(t *testing.T) {
	var packed bytes.Buffer
	if _, err := writeBlocks(&packed, bytes.NewReader(nil), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log"+packedSuffix)
	if err := os.WriteFile(path, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if end, err := reader.End(); err != nil || end != 0 {
		t.Errorf("end %d, want 0 (%v)", end, err)
	}
	n, err := reader.ReadAt(make([]byte, 1), 0)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("read %d bytes, want an empty read (%v)", n, err)
	}
	if err := reader.Close(); err != nil {
		t.Errorf("close %s: %v", path, err)
	}
}

func TestPackedParallelReadAt(t *testing.T) {
	const members = 8
	content := make([]byte, members*blockSize)
	for i := range content {
		content[i] = byte('A' + i/blockSize)
	}
	var packed bytes.Buffer
	if _, err := writeBlocks(&packed, bytes.NewReader(content), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log"+packedSuffix)
	if err := os.WriteFile(path, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenLog(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close %s: %v", path, err)
		}
	})
	const width = 64
	start := make(chan struct{})
	var wg sync.WaitGroup
	for member := range members {
		wg.Go(func() {
			<-start
			at := int64(member * blockSize)
			from := member * blockSize
			want := content[from : from+width]
			for range 10 {
				got := make([]byte, width)
				n, err := reader.ReadAt(got, at)
				if err != nil || n != width || !bytes.Equal(got[:n], want) {
					t.Errorf("offset %d: read %d bytes %q, want %q (%v)", at, n, got[:n], want, err)
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
}

func TestVerifyFindsChangedAndMissingArchives(t *testing.T) {
	a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict})
	commitUntil(t, a, func() bool { return len(stored(t, path, archive, archive)) >= 3 })
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	files := stored(t, path, archive, archive)
	changed := files[1].Path()
	// Rewrite the content with its header kept: one record altered.
	reader, err := OpenRecords(changed)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	header, err := ReadPacked(changed)
	if err != nil {
		t.Fatal(err)
	}
	altered := strings.Replace(string(data), "request.admitted", "request.admittex", 1)
	var out bytes.Buffer
	if _, err := writeBlocks(&out, strings.NewReader(altered), gzip.Header{Comment: headerComment(Event{First: header.First, Last: header.Last, Digest: header.Digest, Bytes: header.Bytes}), ModTime: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(changed, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := []string{files[0].Path(), changed}
	for _, f := range files[3:] {
		paths = append(paths, f.Path())
	}
	all := stored(t, path, archive, filepath.Dir(path))
	for _, f := range all {
		if f.Dir != archive {
			paths = append(paths, f.Path())
		}
	}
	report, err := VerifyChain(append(paths, path), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, problem := range report.Problems {
		found = found || strings.Contains(problem, "does not match the SHA-256")
	}
	if !found || len(report.Missing) != 1 || report.Missing[0] != files[2].Plain() || report.Valid() {
		t.Fatalf("report %+v: want the changed file and %s missing", report, files[2].Plain())
	}
}
