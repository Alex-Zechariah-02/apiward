// Describing a rotated file: the size, SHA-256 and first and last record times of
// its original, read from a plain file's records or a compressed file's header,
// and the SHA-256 of the file as stored for an eviction's record.

package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// describe reads a rotated file once: its size, SHA-256 and the times of its
// first and last records, as an event of kind.
func describe(ctx context.Context, name, kind string) (e Event, err error) {
	file, err := OpenShared(name)
	if err != nil {
		return Event{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return describeRecords(ctx, file, kind)
}

// describeRecords is describe for the open file.
func describeRecords(ctx context.Context, file *os.File, kind string) (Event, error) {
	end, err := End(file)
	if err != nil {
		return Event{}, err
	}
	sum := sha256.New()
	reader := bufio.NewReaderSize(io.TeeReader(stoppable{ctx, io.NewSectionReader(file, 0, end)}, sum), MaxRecordBytes)
	e := Event{Kind: kind, File: filepath.Base(file.Name())}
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

// describeStored describes a file: from its gzip header when compressed,
// else by reading it.
func describeStored(ctx context.Context, f securitylog.File) (e Event, err error) {
	file, err := OpenShared(f.Path())
	if err != nil {
		return Event{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return describeFile(ctx, file, f.Packed)
}

// describeFile is describeStored for the open file, from its start.
func describeFile(ctx context.Context, file *os.File, packed bool) (Event, error) {
	if !packed {
		return describeRecords(ctx, file, "")
	}
	p, err := packedHeader(file)
	if err != nil {
		return Event{}, err
	}
	plain := strings.TrimSuffix(filepath.Base(file.Name()), securitylog.PackedSuffix)
	return Event{File: plain, Bytes: p.Bytes, Digest: p.Digest, First: p.First, Last: p.Last}, nil
}

// describeEvicted describes f in root, its folder, and gives the SHA-256 of the
// file as stored.
func describeEvicted(ctx context.Context, root *os.Root, f securitylog.File) (e Event, digest string, err error) {
	file, _, err := securitylog.OpenIn(root, f.Name)
	if err != nil {
		return Event{}, "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	e, err = describeFile(ctx, file, f.Packed)
	if err != nil {
		return Event{}, "", err
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, stoppable{ctx, io.NewSectionReader(file, 0, math.MaxInt64)}); err != nil {
		return Event{}, "", err
	}
	return e, hex.EncodeToString(sum.Sum(nil)), nil
}
