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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// stoppable reads from its reader until ctx ends.
type stoppable struct {
	ctx context.Context
	io.Reader
}

func (s stoppable) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	return s.Reader.Read(p)
}

// describe reads a rotated file once: its size, SHA-256 and the times of its
// first and last records, as an event of kind.
func describe(ctx context.Context, name, kind string) (e Event, err error) {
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
	reader := bufio.NewReaderSize(io.TeeReader(stoppable{ctx, io.NewSectionReader(file, 0, end)}, sum), MaxRecordBytes)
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

func pack(ctx context.Context, src, dir string, room int64) (Event, error) {
	e, err := describe(ctx, src, KindArchived)
	if err != nil {
		return Event{}, err
	}
	target := filepath.Join(dir, filepath.Base(src)+securitylog.PackedSuffix)
	if err := published(ctx, src, target, e.Digest); err != nil {
		return Event{}, err
	}
	temporary := target + ".tmp"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Event{}, err
	}
	stored, err := writePacked(ctx, src, temporary, e)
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
	if err := securitylog.Rename(temporary, target); err != nil {
		return Event{}, errors.Join(err, os.Remove(temporary))
	}
	e.Archived = stored
	return e, securitylog.SyncDir(dir)
}

// writePacked writes src compressed to temporary, with e's description in
// the header, syncs it and returns its size.
func writePacked(ctx context.Context, src, temporary string, e Event) (stored int64, err error) {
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
	stored, err = writeBlocks(out, stoppable{ctx, io.NewSectionReader(in, 0, end)}, gzip.Header{Name: filepath.Base(src), Comment: securitylog.Header{First: e.First, Last: e.Last, Digest: e.Digest, Bytes: e.Bytes}.Comment(), ModTime: e.Last})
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

// ReadPacked reads the description in the header of the compressed file path.
func ReadPacked(path string) (h securitylog.Header, err error) {
	file, err := OpenShared(path)
	if err != nil {
		return securitylog.Header{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	zr, err := gzip.NewReader(file)
	if err != nil {
		return securitylog.Header{}, err
	}
	defer func() { err = errors.Join(err, zr.Close()) }()
	return readPackedHeader(filepath.Base(path), zr)
}

func readPackedHeader(name string, zr *gzip.Reader) (securitylog.Header, error) {
	h, err := securitylog.ParseComment(zr.Comment, MaxAuditBytes)
	if err != nil {
		return securitylog.Header{}, fmt.Errorf("%s: %w", name, err)
	}
	return h, nil
}

// OpenRecords opens a log file for reading its records: a compressed file
// through a gzip reader. Closing the result closes the file.
func OpenRecords(path string) (io.ReadCloser, error) {
	file, err := OpenShared(path)
	if err != nil || !strings.HasSuffix(path, securitylog.PackedSuffix) {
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
