// Security log queries, cursors and results, and the files a search reads.

package monitor

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

const (
	// securityLogWindow bounds the bytes read from disk at once; a page reads
	// at most PageScan bytes and an export ExportScan, so every answer ends in
	// bounded time and memory however large the files. A window holds at
	// least 64 records of the largest size (audit.MaxRecordBytes); a page
	// reads four windows; an export reads four audit files of the default
	// size (audit.DefaultAuditBytes) and lists at most as many requests as
	// the live window keeps by default (policy.DefaultWindow).
	securityLogWindow = 4 << 20
	PageScan          = 16 << 20
	ExportScan        = 256 << 20
	ExportRows        = 10000
)

// Query holds the filters of one search. Empty filters match all.
type Query struct {
	ref, subject, operation, decision string
	from, to                          time.Time
}

// auditRequestRecord reads a request's record through the record type
// itself, so the reader and the writer share one definition. The stage
// results are left undecoded: views do not show them.
type auditRequestRecord struct {
	audit.Event
	Stages json.RawMessage `json:"stages"`
}

// decodeRecord decodes a request's record; a record of a newer schema than
// this gateway writes, or without a request ID, is unreadable.
func decodeRecord(line []byte) (audit.Event, bool) {
	var record auditRequestRecord
	if json.Unmarshal(line, &record) != nil || record.RequestID == "" || record.Schema > audit.EventSchema {
		return audit.Event{}, false
	}
	return record.Event, true
}

// Cursor is where a search stopped: lines before offset in the
// file whose first record is first are still to be read. first identifies
// the file across a rotation, which renames the active file.
type Cursor struct {
	File   string `json:"f"`
	First  string `json:"i"`
	Offset int64  `json:"o"`
}

type Result struct {
	Items      []RequestView
	Next       *Cursor
	Searched   []string
	Missing    []string
	Unreadable int
}

const (
	filterRef       = "ref"
	filterSubject   = "subject"
	filterOperation = "operation"
	filterDecision  = "decision"
	filterFrom      = "from"
	filterTo        = "to"
)

// queryFilters are the filter names ParseQuery reads, in the order its
// diagnostics name them.
var queryFilters = []string{filterRef, filterSubject, filterOperation, filterDecision, filterFrom, filterTo}

// QueryFilters returns the filter names ParseQuery reads.
func QueryFilters() []string {
	return slices.Clone(queryFilters)
}

// ParseQuery reads the security-log filters from values. It returns the name
// of the first filter, in queryFilters order, that is repeated or invalid, or
// "" when every filter is valid.
func ParseQuery(values map[string][]string) (Query, string) {
	for _, name := range queryFilters {
		if len(values[name]) > 1 {
			return Query{}, name
		}
	}
	get := func(name string) string {
		if v := values[name]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	q := Query{ref: strings.ToLower(get(filterRef)), subject: get(filterSubject), operation: get(filterOperation), decision: get(filterDecision)}
	// No record holds a longer value, so a longer filter could match nothing.
	if len(q.ref) > policy.MaxIDLength {
		return q, filterRef
	}
	if len(q.subject) > policy.MaxSubjectLength {
		return q, filterSubject
	}
	if len(q.operation) > policy.MaxIDLength {
		return q, filterOperation
	}
	if q.decision != "" && !ValidDecision(q.decision) {
		return q, filterDecision
	}
	for _, field := range []struct {
		name string
		at   *time.Time
	}{{filterFrom, &q.from}, {filterTo, &q.to}} {
		if text := get(field.name); text != "" {
			parsed, err := time.Parse(time.RFC3339Nano, text)
			if err != nil {
				return q, field.name
			}
			*field.at = parsed
		}
	}
	if !q.from.IsZero() && !q.to.IsZero() && q.to.Before(q.from) {
		return q, filterTo
	}
	return q, ""
}

func (q Query) matches(view RequestView) bool {
	text := func(value *string) string {
		if value == nil {
			return ""
		}
		return *value
	}
	return (q.ref == "" || view.RequestID == q.ref) &&
		(q.subject == "" || text(view.Subject) == q.subject) &&
		(q.operation == "" || text(view.Operation) == q.operation) &&
		(q.decision == "" || view.Decision == q.decision) &&
		(q.from.IsZero() || !view.Time.Before(q.from)) &&
		(q.to.IsZero() || view.Time.Before(q.to))
}

// LogFiles lists the audit files by path, newest first: the active file,
// then the rotated files of the active and archive ("" for none) folders
// from the newest down. missing names rotated files no longer present: each
// file starts with an audit.rotated record naming the file rotated before
// it, and a named file in neither folder, under either name, is missing
// unless a tombstone says it was evicted. The oldest file's predecessor is
// not checked: the oldest files are evicted, or moved away by an operator.
// A file gone since it was listed is skipped; any other failure to read a
// first record is returned. The list stays bounded by the files present.
func LogFiles(active, archive string) (files, missing []string, err error) {
	rotated, err := audit.RotatedFiles(active, archive)
	if err != nil {
		return nil, nil, err
	}
	return logFiles(active, archive, rotated)
}

func logFiles(active, archive string, rotated []audit.RotatedFile) (files, missing []string, err error) {
	for attempt := 0; attempt < 2; attempt++ {
		evicted, err := audit.Tombstones(active)
		if err != nil {
			return nil, nil, err
		}
		present := map[string]bool{}
		files = []string{active}
		for i := len(rotated) - 1; i >= 0; i-- {
			files = append(files, rotated[i].Path())
			present[rotated[i].Plain()] = true
		}
		missing = []string{}
		recheck := false
		for i, path := range files {
			if i > 0 && i == len(files)-1 {
				break
			}
			head, err := firstRecord(path)
			if errors.Is(err, os.ErrNotExist) {
				recheck = true
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			if i == 0 && head.Kind == "" {
				recheck = true // rotation can expose an empty active file before its marker
			}
			if head.Kind != audit.KindRotated || head.File == "" || present[head.File] || evicted[head.File] {
				continue
			}
			recheck = true
			if i < len(files)-1 {
				missing = append(missing, head.File)
			}
		}
		if !recheck || attempt == 1 {
			return files, missing, nil
		}
		rotated, err = audit.RotatedFiles(active, archive)
		if err != nil {
			return nil, nil, err
		}
	}
	return files, missing, nil
}
