// The first record of an audit file: its identity and the file it names as
// rotated before it.

package monitor

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

type headRecord struct {
	ID     string    `json:"event_id"`
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Reason string    `json:"reason"`
	File   string    `json:"file"`
}

// headBytes is the most that reading a head takes.
const headBytes = audit.MaxRecordBytes + 1

// previous is the file that h names as rotated or replaced before its own, or "".
func (h headRecord) previous() string { return audit.FileBefore(h.Kind, h.Reason, h.File) }

// readHead reads the head of the active file, where an incomplete first line has
// no identity yet.
func readHead(file io.ReaderAt) (headRecord, error) {
	line, whole, err := firstLine(file)
	if err != nil || !whole {
		return headRecord{}, err
	}
	return decodeHead(line), nil
}

// rotatedHead reads the head of a rotated file. Its content no longer changes, so
// an incomplete first line, or none, is an identity too.
func rotatedHead(file io.ReaderAt) (headRecord, error) {
	line, _, err := firstLine(file)
	if err != nil {
		return headRecord{}, err
	}
	return decodeHead(line), nil
}

// batchHead is the head of the file that starts with b.
func batchHead(b *audit.Batch) headRecord {
	if len(b.Lines) > 0 {
		return decodeHead(b.Lines[0].Text)
	}
	if b.Trailer != nil {
		return decodeHead(b.Trailer.Text)
	}
	return headRecord{}
}

// firstLine is the first line of file, without the zero bytes that can follow the
// content of a plain file, and whether no later write changes it.
func firstLine(file io.ReaderAt) (line []byte, whole bool, err error) {
	line, err = bufio.NewReader(io.NewSectionReader(file, 0, headBytes)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	if complete, found := bytes.CutSuffix(line, []byte("\n")); found {
		return complete, true, nil
	}
	line = bytes.TrimRight(line, "\x00")
	return line, len(line) == headBytes, nil
}

// decodeHead gives a line without a usable ID the digest of its text as its ID, so
// that a cursor can always prove its file.
func decodeHead(line []byte) headRecord {
	var record headRecord
	if json.Unmarshal(line, &record) != nil {
		record = headRecord{}
	}
	if record.ID == "" || len(record.ID) > maxFirst {
		sum := sha256.Sum256(line)
		record.ID = "damaged-" + hex.EncodeToString(sum[:])
	}
	return record
}
