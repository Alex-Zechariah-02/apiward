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

// describeRecords is describe for the open file. Only the first and last valid
// record timestamps are kept, so valid files parse RFC3339 at most twice while
// hashing every byte once.
func describeRecords(ctx context.Context, file *os.File, kind string) (Event, error) {
	end, err := End(file)
	if err != nil {
		return Event{}, err
	}
	sum := sha256.New()
	reader := bufio.NewReaderSize(io.TeeReader(stoppable{ctx, io.NewSectionReader(file, 0, end)}, sum), MaxRecordBytes)
	e := Event{Kind: kind, File: filepath.Base(file.Name())}
	var lastBuf [35]byte
	lastLen := 0
	for {
		line, err := reader.ReadSlice('\n')
		e.Bytes += int64(len(line))
		if len(line) > 0 && err == nil {
			if raw, ok := timeBytes(line); ok {
				if e.First.IsZero() {
					if at, parseErr := time.Parse(time.RFC3339Nano, string(raw)); parseErr == nil {
						e.First, e.Last = at, at
					}
				} else {
					lastLen = copy(lastBuf[:], raw)
				}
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
	if lastLen > 0 {
		if at, parseErr := time.Parse(time.RFC3339Nano, string(lastBuf[:lastLen])); parseErr == nil {
			e.Last = at
		} else {
			at, err := lastTime(ctx, file, end)
			if err != nil {
				return Event{}, err
			}
			if !at.IsZero() {
				e.Last = at
			}
		}
	}
	e.Digest = hex.EncodeToString(sum.Sum(nil))
	return e, nil
}

// lastTime is the fallback when a file ends with a malformed "time" field of
// RFC3339 length: it parses every line to find the exact last valid time.
func lastTime(ctx context.Context, file *os.File, end int64) (time.Time, error) {
	reader := bufio.NewReaderSize(stoppable{ctx, io.NewSectionReader(file, 0, end)}, MaxRecordBytes)
	var last time.Time
	for {
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 && err == nil {
			if raw, ok := timeBytes(line); ok {
				if at, parseErr := time.Parse(time.RFC3339Nano, string(raw)); parseErr == nil {
					last = at
				}
			}
		}
		if err == io.EOF {
			return last, nil
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return time.Time{}, err
		}
	}
}

// recordTime reads a record's time without decoding the rest of it.
func recordTime(line []byte) (time.Time, bool) {
	text, ok := timeBytes(line)
	if !ok {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, string(text))
	return at, err == nil
}

// timeBytes locates a record's raw RFC3339 time field without allocating.
// Valid RFC3339Nano strings are 20 to 35 bytes long.
func timeBytes(line []byte) ([]byte, bool) {
	_, rest, found := bytes.Cut(line, []byte(`"time":"`))
	if !found {
		return nil, false
	}
	text, _, found := bytes.Cut(rest, []byte(`"`))
	if !found || len(text) < 20 || len(text) > 35 {
		return nil, false
	}
	return text, true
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
// file as stored. Plain rotated files trimmed to their logical end reuse the
// single-pass digest from describeRecords.
func describeEvicted(ctx context.Context, root *os.Root, f securitylog.File) (e Event, digest string, err error) {
	file, info, err := securitylog.OpenIn(root, f.Name)
	if err != nil {
		return Event{}, "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	e, err = describeFile(ctx, file, f.Packed)
	if err != nil {
		return Event{}, "", err
	}
	if !f.Packed && info.Size() == e.Bytes {
		return e, e.Digest, nil
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, stoppable{ctx, io.NewSectionReader(file, 0, math.MaxInt64)}); err != nil {
		return Event{}, "", err
	}
	return e, hex.EncodeToString(sum.Sum(nil)), nil
}
