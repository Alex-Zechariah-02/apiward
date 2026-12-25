// A file that a gateway writes while it is read.

package audit

import (
	"bytes"
	"testing"
)

// livingFile is a zero-filled file whose writer fills the rest as soon as a read
// has met the zeros.
type livingFile struct {
	data []byte
	end  int
}

func (l *livingFile) ReadAt(p []byte, off int64) (int, error) {
	n := copy(p, l.data[off:])
	if int(off)+n > l.end {
		copy(l.data[l.end:], bytes.Repeat([]byte("{}\n"), (len(l.data)-l.end)/3))
	}
	return n, nil
}

func TestContentBesideTheWriter(t *testing.T) {
	t.Parallel()
	const held, size = 3 << 16, 3 << 20
	file := &livingFile{data: make([]byte, size), end: held}
	copy(file.data, bytes.Repeat([]byte("{}\n"), held/3))
	data, err := contentOf(file, size)
	if err != nil {
		t.Fatal(err)
	}
	if at := bytes.IndexByte(data, 0); at >= 0 || len(data) < held {
		t.Fatalf("%d bytes with a zero at %d, want at least %d without one", len(data), at, held)
	}
}
