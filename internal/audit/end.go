// The logical end of an audit file. A zero-filled active file (fill.go)
// carries zero bytes after its records; its content ends at the first zero
// byte after its last newline. JSON text never holds a zero byte (RFC 8259
// §7 requires control characters in strings to be escaped), so a file
// written by appending ends where it always did.

package audit

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// Content returns the content of data, the bytes of an audit file: up to the
// first zero byte after its last newline, or all of data.
func Content(data []byte) []byte {
	line := bytes.LastIndexByte(data, '\n') + 1
	if i := bytes.IndexByte(data[line:], 0); i >= 0 {
		return data[:line+i]
	}
	return data
}

// ReadContent reads the content of the audit file at path, plain or
// compressed. The end is found first: a gateway that writes meanwhile puts its
// records over the zero tail, and a read in parts up to the end of the file
// would meet zeros between two records.
func ReadContent(path string) (data []byte, err error) {
	if strings.HasSuffix(path, securitylog.PackedSuffix) {
		return unpacked(path)
	}
	file, err := filecheck.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	return contentOf(file, info.Size())
}

// unpacked reads the content of a compressed file, which has no zero tail.
func unpacked(path string) (data []byte, err error) {
	records, err := OpenRecords(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, records.Close()) }()
	return io.ReadAll(records)
}

// contentOf reads the content of r, a file of size bytes that may be written
// meanwhile.
func contentOf(r io.ReaderAt, size int64) ([]byte, error) {
	end, err := endAt(r, size)
	if err != nil {
		return nil, err
	}
	data := make([]byte, end)
	_, err = io.ReadFull(io.NewSectionReader(r, 0, end), data)
	return data, err
}

// End returns the logical end of file, the length of its Content. It reads
// backwards past the zero tail, then the last record's bytes before it.
func End(file *os.File) (int64, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	return endAt(file, info.Size())
}

// EndBefore is the end of log, at most synced, where a batch ends. It reads
// nothing after synced.
func EndBefore(log LogReader, synced int64) (int64, error) {
	plain, ok := log.(plainLog)
	if !ok {
		end, err := log.End()
		return min(end, synced), err
	}
	info, err := plain.Stat()
	if err != nil {
		return 0, err
	}
	return endBefore(plain, info.Size(), synced)
}

func endBefore(r io.ReaderAt, size, synced int64) (int64, error) {
	if size >= synced {
		return synced, nil
	}
	return endAt(r, size)
}

func endAt(r io.ReaderAt, end int64) (int64, error) {
	window := make([]byte, min(end, MaxRecordBytes))
	read := func(dst []byte, off int64) error {
		n, err := r.ReadAt(dst, off)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if n < len(dst) {
			// trim removes only the zero tail, so bytes missing past the file's end are zeros.
			clear(dst[n:])
		}
		return nil
	}
	for end > 0 {
		base := max(end-int64(len(window)), 0)
		chunk := window[:end-base]
		if err := read(chunk, base); err != nil {
			return 0, err
		}
		if kept := len(bytes.TrimRight(chunk, "\x00")); kept > 0 {
			end = base + int64(kept)
			break
		}
		end = base
	}
	// A record is at most MaxRecordBytes, so the last newline is in reach.
	base := max(end-int64(len(window)), 0)
	tail := window[:end-base]
	if err := read(tail, base); err != nil {
		return 0, err
	}
	return base + int64(len(Content(tail))), nil
}

func readAt(r io.ReaderAt, dst []byte, off int64) error {
	n, err := r.ReadAt(dst, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if n < len(dst) {
		return io.ErrUnexpectedEOF
	}
	return nil
}
