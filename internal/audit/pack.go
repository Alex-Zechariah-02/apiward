// Compressing a rotated file: one pass describes it (size, SHA-256 and the
// times of its first and last records), a second writes it gzip-compressed
// in blocks (blocks.go; RFC 1952, Go's default level, as Caddy's rotated
// logs) to a temporary
// name, syncs it, renames it and syncs the folder, so a crash leaves either
// no compressed file or a complete one. The description goes in the gzip
// header's comment, so eviction and verification read it without
// decompressing the file.

package audit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// describe reads a rotated file once: its size, SHA-256 and the times of its
// first and last records, as an event of kind.
func describe(name, kind string) (e Event, err error) {
	file, err := OpenShared(name)
	if err != nil {
		return Event{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	end, err := End(file)
	if err != nil {
		return Event{}, err
	}
	sum := sha256.New()
	reader := bufio.NewReaderSize(io.TeeReader(io.NewSectionReader(file, 0, end), sum), MaxRecordBytes)
	e = Event{Kind: kind, File: filepath.Base(name)}
	for {
		line, err := reader.ReadSlice('\n')
		e.Bytes += int64(len(line))
		if len(line) > 0 && err == nil {
			if at, ok := recordTime(line); ok {
				if e.First.IsZero() {
					e.First = at
				}
				e.Last = at
			}
		}
		if err == io.EOF {
			break
		}
		// A line longer than the buffer is no record; its bytes still count.
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return Event{}, err
		}
	}
	e.Digest = hex.EncodeToString(sum.Sum(nil))
	return e, nil
}

// recordTime reads a record's time without decoding the rest of it.
func recordTime(line []byte) (time.Time, bool) {
	_, rest, found := bytes.Cut(line, []byte(`"time":"`))
	if !found {
		return time.Time{}, false
	}
	text, _, found := bytes.Cut(rest, []byte(`"`))
	if !found {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, string(text))
	return at, err == nil
}

func pack(src, dir string, room int64) (Event, error) {
	e, err := describe(src, KindArchived)
	if err != nil {
		return Event{}, err
	}
	target := filepath.Join(dir, filepath.Base(src)+packedSuffix)
	if err := vacant(target, e.Digest); err != nil {
		return Event{}, err
	}
	temporary := target + ".tmp"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Event{}, err
	}
	stored, err := writePacked(src, temporary, e)
	if err != nil {
		return Event{}, errors.Join(err, os.Remove(temporary))
	}
	if stored > room {
		if err := os.Remove(temporary); err != nil {
			return Event{}, err
		}
		return Event{}, errArchiveFull
	}
	fault.CrashPoint("audit-pack-before-rename")
	if err := filecheck.Rename(temporary, target); err != nil {
		return Event{}, errors.Join(err, os.Remove(temporary))
	}
	e.Archived = stored
	return e, filecheck.SyncDir(dir)
}

// writePacked writes src compressed to temporary, with e's description in
// the header, syncs it and returns its size.
func writePacked(src, temporary string, e Event) (stored int64, err error) {
	in, err := OpenShared(src)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	end, err := End(in)
	if err != nil {
		return 0, err
	}
	// 0600 keeps an archived file readable only by the gateway's user.
	// #nosec G304 -- a temporary in the configured audit folder
	out, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return 0, err
	}
	stored, err = writeBlocks(out, io.NewSectionReader(in, 0, end), gzip.Header{Name: filepath.Base(src), Comment: headerComment(e), ModTime: e.Last})
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return 0, err
	}
	return stored, nil
}

// headerComment is the description a compressed file carries.
func headerComment(e Event) string {
	return fmt.Sprintf("first=%s last=%s sha256=%s bytes=%d", e.First.Format(time.RFC3339Nano), e.Last.Format(time.RFC3339Nano), e.Digest, e.Bytes)
}

// Packed is the description in a compressed file's header.
type Packed struct {
	First, Last time.Time
	Digest      string // SHA-256 of the uncompressed content
	Bytes       int64  // uncompressed size
}

var (
	errFirstTime  = errors.New("invalid first time in its gzip header")
	errLastTime   = errors.New("invalid last time in its gzip header")
	errPackedSize = fmt.Errorf("the size in its gzip header is not 0 to %d bytes", MaxAuditBytes)
)

type headerError struct{ name, field string }

func (e *headerError) Error() string {
	return e.name + ": missing " + e.field + " in its gzip header"
}

// ReadPacked reads the description in the header of the compressed file path.
func ReadPacked(path string) (p Packed, err error) {
	file, err := OpenShared(path)
	if err != nil {
		return Packed{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	zr, err := gzip.NewReader(file)
	if err != nil {
		return Packed{}, err
	}
	defer func() { err = errors.Join(err, zr.Close()) }()
	return readPackedHeader(filepath.Base(path), zr)
}

func readPackedHeader(name string, zr *gzip.Reader) (Packed, error) {
	var p Packed
	var hasFirst, hasLast, hasBytes bool
	for field := range strings.FieldsSeq(zr.Comment) {
		key, value, _ := strings.Cut(field, "=")
		switch key {
		case "first":
			hasFirst = true
			at, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return Packed{}, fmt.Errorf("%s: %w", name, errFirstTime)
			}
			p.First = at
		case "last":
			hasLast = true
			at, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return Packed{}, fmt.Errorf("%s: %w", name, errLastTime)
			}
			p.Last = at
		case "sha256":
			p.Digest = value
		case "bytes":
			hasBytes = true
			size, err := strconv.ParseInt(value, 10, 64)
			if err != nil || size < 0 || size > MaxAuditBytes {
				return Packed{}, fmt.Errorf("%s: %w", name, errPackedSize)
			}
			p.Bytes = size
		}
	}
	if !hasFirst {
		return Packed{}, &headerError{name: name, field: "first"}
	}
	if !hasLast {
		return Packed{}, &headerError{name: name, field: "last"}
	}
	if p.Digest == "" {
		return Packed{}, &headerError{name: name, field: "sha256"}
	}
	if !hasBytes {
		return Packed{}, &headerError{name: name, field: "bytes"}
	}
	return p, nil
}

// OpenRecords opens a log file for reading its records: a compressed file
// through a gzip reader. Closing the result closes the file.
func OpenRecords(path string) (io.ReadCloser, error) {
	file, err := OpenShared(path)
	if err != nil || !strings.HasSuffix(path, packedSuffix) {
		return file, err
	}
	zr, err := gzip.NewReader(file)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return packedReader{Reader: zr, file: file}, nil
}

// packedReader closes the gzip reader and its file together.
type packedReader struct {
	*gzip.Reader
	file *os.File
}

func (r packedReader) Close() error { return errors.Join(r.Reader.Close(), r.file.Close()) }
