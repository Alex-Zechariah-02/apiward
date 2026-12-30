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
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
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

// pack is packInto for the folder dir.
func pack(ctx context.Context, src, dir string, room int64) (e placed, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return placed{}, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return packInto(ctx, src, root, room)
}

// packInto publishes the file src compressed in root, when that takes at most
// room bytes. It replaces a copy there only when the new one holds what its header
// says: the second reading of src may differ from the first.
func packInto(ctx context.Context, src string, root *os.Root, room int64) (placed, error) {
	e, err := describe(ctx, src, KindArchived)
	if err != nil {
		return placed{}, unreadable(err)
	}
	name := filepath.Base(src) + securitylog.PackedSuffix
	old, err := published(ctx, src, root, name, e.Digest)
	if err != nil {
		return placed{}, err
	}
	out, err := securitylog.Temporary(root, name)
	if err != nil {
		return placed{}, err
	}
	temporary := filepath.Base(out.Name())
	stored, err := writePacked(ctx, src, out, e)
	if err != nil {
		return placed{}, errors.Join(err, root.Remove(temporary))
	}
	if stored > room {
		if err := root.Remove(temporary); err != nil {
			return placed{}, err
		}
		return placed{}, errArchiveFull
	}
	fault.CrashPoint("audit-pack-before-rename")
	if old != nil {
		err = intact(ctx, root, temporary, true, e)
	}
	var file os.FileInfo
	if err == nil {
		file, err = publish(root, temporary, name, old)
	}
	if err != nil {
		return placed{}, errors.Join(err, root.Remove(temporary))
	}
	e.Archived = stored
	return placed{e, file}, securitylog.SyncRoot(root)
}

// writePacked writes src compressed to out, with e's description in the header,
// syncs and closes out and returns its size.
func writePacked(ctx context.Context, src string, out *os.File, e Event) (stored int64, err error) {
	defer func() { err = errors.Join(err, out.Close()) }()
	in, err := filecheck.Open(src)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	end, err := End(in)
	if err != nil {
		return 0, err
	}
	stored, err = writeBlocks(out, stoppable{ctx, io.NewSectionReader(in, 0, end)}, gzip.Header{Name: filepath.Base(src), Comment: securitylog.Header{First: e.First, Last: e.Last, Digest: e.Digest, Bytes: e.Bytes}.Comment(), ModTime: e.Last})
	if err != nil {
		return 0, err
	}
	return stored, out.Sync()
}

// ReadPacked reads the description in the header of the compressed file path.
func ReadPacked(path string) (h securitylog.Header, err error) {
	file, err := filecheck.Open(path)
	if err != nil {
		return securitylog.Header{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return packedHeader(file)
}

// packedHeader is ReadPacked for the open file.
func packedHeader(file *os.File) (h securitylog.Header, err error) {
	zr, err := gzip.NewReader(file)
	if err != nil {
		return securitylog.Header{}, err
	}
	defer func() { err = errors.Join(err, zr.Close()) }()
	return readPackedHeader(filepath.Base(file.Name()), zr)
}

func readPackedHeader(name string, zr *gzip.Reader) (securitylog.Header, error) {
	h, err := securitylog.ParseComment(zr.Comment, largestFile)
	if err != nil {
		return securitylog.Header{}, fmt.Errorf("%s: %w", name, err)
	}
	return h, nil
}

// OpenRecords opens a log file for reading its records: a compressed file
// through a gzip reader. Closing the result closes the file.
func OpenRecords(path string) (io.ReadCloser, error) {
	file, err := filecheck.Open(path)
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
