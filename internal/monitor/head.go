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
	ID   string    `json:"event_id"`
	Time time.Time `json:"time"`
	Kind string    `json:"kind"`
	File string    `json:"file"`
}

// headBytes is the most that readHead reads.
const headBytes = audit.MaxRecordBytes + 1

// previous is the file that a rotation record names, or "".
func (h headRecord) previous() string {
	if h.Kind != audit.KindRotated {
		return ""
	}
	return h.File
}

// An incomplete first line has no identity yet; a damaged complete line has
// its own digest so a cursor cannot mistake it for an empty file.
func readHead(file io.ReaderAt) (headRecord, error) {
	line, err := bufio.NewReader(io.NewSectionReader(file, 0, headBytes)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return headRecord{}, err
	}
	complete, found := bytes.CutSuffix(line, []byte("\n"))
	if !found {
		return headRecord{}, nil
	}
	return decodeHead(complete), nil
}

func decodeHead(line []byte) headRecord {
	var record headRecord
	if json.Unmarshal(line, &record) != nil {
		sum := sha256.Sum256(line)
		return headRecord{ID: "damaged-" + hex.EncodeToString(sum[:])}
	}
	return record
}
