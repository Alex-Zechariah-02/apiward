// Telling the copies of one rotated file from different files of its name.

package audit

import (
	"bytes"
	"context"
	"errors"
	"os"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// sameContent reports whether two files of one plain name hold the same
// content: describe gives each the digest of its original.
func sameContent(ctx context.Context, kept, f securitylog.File, describe func(context.Context, securitylog.File) (Event, error)) (bool, error) {
	a, err := describe(ctx, kept)
	if err != nil {
		return false, err
	}
	b, err := describe(ctx, f)
	if err != nil {
		return false, err
	}
	return a.Digest == b.Digest, nil
}

// listEnds is listWhole for a snapshot: it tells copies by sameEnds, so it
// reads little however large the files are, and stops with ctx.
func listEnds(ctx context.Context, active string, archive folder) (Listing, error) {
	var compared int64
	found, err := listFiles(active, archive, func(kept, f securitylog.File) (bool, error) {
		same, read, err := sameEnds(ctx, kept, f)
		compared += read
		return same, err
	})
	found.Compared = compared
	return found, err
}

// endBytes is what sameEnds reads at each end of a file: a first record's ID and
// the chain record that ends the last batch lie well within it.
const endBytes = 4 << 10

// sameEnds reports whether two files of one plain name are copies, from their
// size and endBytes at each end. A record's ID never repeats, so files that the
// log wrote differ there; a copy damaged in the middle does not. read is the
// content read.
func sameEnds(ctx context.Context, kept, f securitylog.File) (same bool, read int64, err error) {
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	if kept.Packed && f.Packed {
		same, err = sameContent(ctx, kept, f, describeStored) // reads the headers only
		return same, 0, err
	}
	a, err := os.Stat(kept.Path())
	if err != nil {
		return false, 0, err
	}
	b, err := os.Stat(f.Path())
	if err != nil || os.SameFile(a, b) {
		return err == nil, 0, err
	}
	first, err := OpenLog(kept.Path())
	if err != nil {
		return false, 0, err
	}
	defer func() { err = errors.Join(err, first.Close()) }()
	second, err := OpenLog(f.Path())
	if err != nil {
		return false, 0, err
	}
	defer func() { err = errors.Join(err, second.Close()) }()
	end, err := contentEnd(kept, a, first)
	if err != nil {
		return false, 0, err
	}
	if other, err := contentEnd(f, b, second); err != nil || other != end {
		return false, 0, err
	}
	size := min(end, endBytes)
	one, two := make([]byte, size), make([]byte, size)
	for _, at := range [...]int64{0, end - size} {
		if err := errors.Join(readAt(first, one, at), readAt(second, two, at)); err != nil {
			return false, read, err
		}
		read += 2 * size
		if !bytes.Equal(one, two) {
			return false, read, nil
		}
	}
	return true, read, nil
}

// contentEnd is where the content of f ends. Only a plain file whose last byte
// is zero, which a file replaced after a failed write can leave, is searched for
// it.
func contentEnd(f securitylog.File, info os.FileInfo, log LogReader) (int64, error) {
	if f.Packed || info.Size() == 0 {
		return log.End()
	}
	last := make([]byte, 1)
	if err := readAt(log, last, info.Size()-1); err != nil || last[0] != 0 {
		return info.Size(), err
	}
	return log.End()
}
