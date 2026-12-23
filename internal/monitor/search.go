// Security log queries, cursors and results, and the files a search reads.

package monitor

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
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
	Filter
	from, to time.Time
}

// decodeRecord decodes a request's record; a record of a newer schema than
// this gateway writes, or without a request ID, is unreadable.
func decodeRecord(line []byte) (audit.Event, bool) {
	var event audit.Event
	if json.Unmarshal(line, &event) != nil || event.RequestID == "" || event.Schema > audit.EventSchema {
		return audit.Event{}, false
	}
	return event, true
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
	Items    []RequestView
	Next     *Cursor
	Searched []string
	Missing  []string
	// Unlisted reports an archive folder that could not be listed: it may
	// hold files that Missing does not name.
	Unlisted   bool
	Unreadable int
	// Read is how many bytes of the files the search read.
	Read int64
}

const (
	filterRef       = "ref"
	filterSubject   = "subject"
	filterOperation = "operation"
	filterDecision  = "decision"
	filterFrom      = "from"
	filterTo        = "to"
)

// QueryFilters returns the filter names ParseQuery reads, in the order its
// diagnostics name them.
func QueryFilters() []string {
	return []string{filterRef, filterSubject, filterOperation, filterDecision, filterFrom, filterTo}
}

// ParseQuery reads the security-log filters from values. It returns the name
// of the first filter, in QueryFilters order, that is repeated or invalid, or
// "" when every filter is valid.
func ParseQuery(values map[string][]string) (Query, string) {
	for _, name := range QueryFilters() {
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
	f, failed := ParseFilter(get)
	q := Query{Filter: f}
	if failed != "" {
		return q, failed
	}
	for _, field := range []struct {
		name string
		at   *time.Time
	}{{filterFrom, &q.from}, {filterTo, &q.to}} {
		if text := get(field.name); text != "" {
			parsed, err := time.Parse(time.RFC3339Nano, text)
			if err != nil || parsed.IsZero() {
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
	return q.Match(view.RequestID, text(view.Subject), text(view.Operation), view.Decision) &&
		(q.from.IsZero() || !view.Time.Before(q.from)) &&
		(q.to.IsZero() || view.Time.Before(q.to))
}

// LogFiles lists the audit files by path, newest first: the active file,
// then the rotated files of the active and archive ("" for none) folders
// from the newest down. missing names rotated files no longer present: each
// file starts with an audit.rotated record naming the file rotated before
// it, and a named file in neither folder, under either name, is missing
// unless a tombstone says it was evicted. An absent predecessor of the
// oldest file repeats the listing and is never named missing — the oldest
// files are evicted, or moved away by an operator — unless an archive
// folder cannot be listed, which makes it missing: its own files may be
// there. A file gone since it was listed is skipped; any other failure to
// read a first record is returned, except the oldest file's, which the
// scan reports. The list stays bounded by the files present.
// With an archive folder that cannot be listed, the oldest file's evicted
// predecessor is named missing too: a tombstone exists only while older
// files stay, and they may be in that archive.
// unlisted reports such an archive folder at the last listing: a damaged
// first record names no predecessor, so an empty missing proves nothing then.
// A listing that changes while it is checked is taken again, up to
// maxListings times: a log still moving fails the search with errRotating
// rather than naming a present file as missing.
func LogFiles(active, archive string) (files, missing []string, unlisted bool, err error) {
	return logFiles(active, func() (audit.Listing, error) {
		return audit.ListFiles(active, archive)
	})
}

// maxListings bounds how often logFiles relists the audit files while they
// keep moving.
const maxListings = 8

// errRotating ends a search whose audit files moved at every listing.
var errRotating = errors.New("security log files moved during every listing")

func logFiles(active string, list func() (audit.Listing, error)) (files, missing []string, unlisted bool, err error) {
	var rotated []securitylog.File
	for attempt := range maxListings {
		found, err := list()
		if err != nil {
			return nil, nil, false, err
		}
		unlisted = found.Unlisted != nil
		if attempt > 0 && slices.Equal(rotated, found.Files) {
			return files, missing, unlisted, nil
		}
		rotated = found.Files
		evicted, err := audit.Tombstones(active)
		if err != nil {
			return nil, nil, false, err
		}
		present := map[string]bool{}
		files = []string{active}
		for _, r := range slices.Backward(rotated) {
			files = append(files, r.Path())
			present[r.Plain()] = true
		}
		missing = []string{}
		recheck := false
		for i, path := range files {
			oldest := i > 0 && i == len(files)-1
			head, err := firstRecord(path)
			// The scan reports an unreadable oldest file when the scan reaches the file.
			if errors.Is(err, os.ErrNotExist) || err != nil && oldest {
				recheck = true
				continue
			}
			if err != nil {
				return nil, nil, false, err
			}
			if i == 0 && head.Kind == "" {
				recheck = true // rotation can expose an empty active file before its marker
			}
			if head.Kind != audit.KindRotated || head.File == "" || present[head.File] {
				continue
			}
			// A tombstone exists only while older files stay in the archive.
			if evicted[head.File] && (i < len(files)-1 || !unlisted) {
				continue
			}
			recheck = true
			if i < len(files)-1 || unlisted {
				missing = append(missing, head.File)
			}
		}
		if !recheck {
			return files, missing, unlisted, nil
		}
	}
	return nil, nil, false, errRotating
}
