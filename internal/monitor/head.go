// Audit file identities and rotation markers from one bounded first-line read.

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

func firstRecord(path string) (head headRecord, err error) {
	file, err := audit.OpenLog(path)
	if err != nil {
		return headRecord{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return readHead(file)
}

// An incomplete first line has no identity yet; a damaged complete line has
// its own digest so a cursor cannot mistake it for an empty file.
func readHead(file io.ReaderAt) (headRecord, error) {
	line, err := bufio.NewReader(io.NewSectionReader(file, 0, audit.MaxRecordBytes+1)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return headRecord{}, err
	}
	complete, found := bytes.CutSuffix(line, []byte("\n"))
	if !found {
		return headRecord{}, nil
	}
	var record headRecord
	if json.Unmarshal(complete, &record) != nil {
		sum := sha256.Sum256(complete)
		record = headRecord{ID: "damaged-" + hex.EncodeToString(sum[:])}
	}
	return record, nil
}
