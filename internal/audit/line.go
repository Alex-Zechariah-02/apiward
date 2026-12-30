// One line of a security log file, decoded once for every reader. The members
// that lead an ordinary event are read by the layout that the writer gives them;
// any other line goes through encoding/json.

package audit

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ReadSchema is the newest version of the event envelope that this program
	// reads; EventSchema is the one that it writes.
	ReadSchema = numberSchema
	// chainSchema is the first version whose every batch ends with an
	// audit.chain record. Of the version before it, only the last writers did so.
	chainSchema = 9
	// numberSchema is the first version whose trailers number their batches and
	// whose recovery records name the end of a range.
	numberSchema = 10
)

// Line is one record line of a batch.
type Line struct {
	// Start and End are offsets in the uncompressed content, End the one after
	// the newline. Text has no newline.
	Start, End int64
	Text       []byte
	// Damaged marks a line that holds no record. Nothing below is set then.
	Damaged   bool
	Schema    int
	Run       string // the part of event_id before the hyphen before schema 10
	Seq       int64
	Time      time.Time
	Kind      string
	RequestID string
	// Control holds the members below. It is nil for an ordinary event, and
	// never for a record of kind audit.* or one that names a transition.
	Control *Control
	// tied: event_id is made of the run and the sequence number.
	tied       bool
	identified bool
}

// Control is what the log's readers need of a record about the log itself or a
// transition. A nil offset, and the zero value of the others, is an absent member.
type Control struct {
	Transition string `json:"transition"`
	Reason     string `json:"reason"`
	File       string `json:"file"`
	Digest     string `json:"sha256"`
	Target     string `json:"target"`
	Signature  string `json:"signature"`
	Offset     *int64 `json:"offset"`
	Stop       *int64 `json:"end"`
	// The numbers of a schema 10 trailer.
	Batch    int64  `json:"batch"`
	Records  int64  `json:"records"`
	First    int64  `json:"first_seq"`
	Previous string `json:"previous_sha256"`
	// A record in parts carries one of the two IDs.
	Part     int64  `json:"part"`
	Parts    int64  `json:"parts"`
	Delivery string `json:"delivery_id"`
	Summary  string `json:"summary_id"`
}

type envelope struct {
	Schema    int       `json:"schema"`
	Run       string    `json:"run"`
	ID        string    `json:"event_id"`
	Time      time.Time `json:"time"`
	Seq       int64     `json:"seq"`
	Kind      string    `json:"kind"`
	RequestID string    `json:"request_id"`
	Control
}

// chained reports a schema whose batches end with a trailer. Only older logs can
// lack the numbers of their records.
func chained(schema int) bool { return schema >= chainSchema && schema <= ReadSchema }

// trailer reports the record that ends a batch.
func (l *Line) trailer() bool { return !l.Damaged && l.Kind == KindChain && l.Schema <= ReadSchema }

// decode reads the record of text, which starts at offset start and has size
// bytes with its newline. run is the run of the line before, kept once in memory.
func (l *Line) decode(text []byte, start, size int64, run string) {
	*l = Line{Start: start, End: start + size}
	if size <= MaxRecordBytes && (l.lead(text, run) || l.full(text)) {
		return
	}
	*l = Line{Start: start, End: start + size, Damaged: true}
}

// lead reads an ordinary event of schema 9 or 10 as the writer lays it out. It
// reports false for any other line.
func (l *Line) lead(text []byte, last string) bool {
	c := cursor{rest: text}
	schema := c.number(`{"schema":`)
	var run []byte
	if schema == numberSchema {
		run = c.word(`,"run":"`)
	}
	id := c.word(`,"event_id":"`)
	at := c.word(`,"time":"`)
	seq := c.number(`,"seq":`)
	kind := c.word(`,"kind":"`)
	if c.bad || schema != chainSchema && schema != numberSchema || !bytes.HasSuffix(c.rest, []byte("}")) {
		return false
	}
	if len(kind) == 0 || bytes.HasPrefix(kind, []byte("audit.")) || !utf8.Valid(text) || !json.Valid(text) {
		return false
	}
	prefix, number, named := bytes.Cut(id, []byte("-"))
	if schema == chainSchema && named {
		run = prefix
	}
	if len(run) == 0 || l.Time.UnmarshalText(at) != nil || l.Time.IsZero() {
		return false
	}
	if bytes.HasPrefix(c.rest, []byte(`,"request_id":"`)) {
		l.RequestID = string(c.word(`,"request_id":"`))
	}
	if !ordinary(c.rest) {
		return false
	}
	l.Schema, l.Seq, l.Kind = int(schema), seq, eventKind(kind)
	var digits [20]byte
	l.identified = len(id) > 0
	l.tied = bytes.Equal(prefix, run) && bytes.Equal(number, strconv.AppendInt(digits[:0], seq, 10))
	if l.Run = last; string(run) != last {
		l.Run = string(run)
	}
	return !c.bad
}

// ordinary reports whether members, the rest of a valid record, are only those of
// an event: no name is one that encoding/json could read into the envelope, in any
// case, and none has an escape.
func ordinary(members []byte) bool {
	if bytes.IndexByte(members, '\\') >= 0 {
		return false
	}
	for at := 0; ; {
		colon := bytes.IndexByte(members[at:], ':')
		if colon < 0 {
			return true
		}
		end := at + colon
		at = end + 1
		for end > 0 && members[end-1] != '"' && strings.IndexByte(space, members[end-1]) >= 0 {
			end--
		}
		// The name before a colon is between the last two quotes. Another colon can
		// only give a name too many.
		name, quoted := bytes.CutSuffix(members[:end], []byte(`"`))
		if quoted && reserved(name[bytes.LastIndexByte(name, '"')+1:], members[at:]) {
			return false
		}
	}
}

// space is what JSON allows around a name and its value.
const space = " \t\r\n"

// reserved reports a name that a record holds once, before its other members, or that
// only a record with a Control has. The reason of an ordinary event is text: value is
// what follows the name.
func reserved(name, value []byte) bool {
	var lower [16]byte // longer than each name below
	for i, c := range name {
		switch {
		case c >= utf8.RuneSelf:
			return true // encoding/json takes some letters for others
		case i == len(lower):
			return false
		case 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		}
		lower[i] = c
	}
	switch string(lower[:len(name)]) {
	case "schema", "kind", "event_id", "run", "time", "seq", "request_id", "transition", "part", "parts",
		"file", "sha256", "target", "signature", "offset", "end", "batch", "records", "first_seq", "previous_sha256", "delivery_id", "summary_id":
		return true
	case "reason":
		return !bytes.HasPrefix(bytes.TrimLeft(value, space), []byte(`"`))
	}
	return false
}

// eventKind is string(kind), without a copy for the kinds of most records.
func eventKind(kind []byte) string {
	for _, known := range [...]string{RequestAdmitted, RequestForwarded, RequestRejected} {
		if string(kind) == known {
			return known
		}
	}
	return string(kind)
}

// full reads any record with encoding/json. A record of a schema newer than
// ReadSchema counts whatever else it holds.
func (l *Line) full(text []byte) bool {
	var e envelope
	err := json.Unmarshal(text, &e)
	prefix, _, tied := strings.Cut(e.ID, "-")
	if !tied {
		prefix = ""
	}
	run := e.Run
	if e.Schema < numberSchema || e.Schema > ReadSchema && run == "" {
		run = prefix
	}
	if e.Schema <= ReadSchema && (err != nil || e.Kind == "" || e.Schema != 0 && e.Time.IsZero()) || chained(e.Schema) && run == "" {
		return false
	}
	l.Schema, l.Run, l.Seq, l.Time, l.Kind, l.RequestID, l.Control = e.Schema, run, e.Seq, e.Time, e.Kind, e.RequestID, &e.Control
	l.identified = e.ID != ""
	l.tied = e.ID == run+"-"+strconv.FormatInt(e.Seq, 10)
	return true
}

// cursor reads the members of a record in their order. bad is set once one is
// not there, or holds an escape.
type cursor struct {
	rest []byte
	bad  bool
}

// word reads the string after the text name, up to its closing quote.
func (c *cursor) word(name string) []byte {
	rest, found := bytes.CutPrefix(c.rest, []byte(name))
	value, rest, closed := bytes.Cut(rest, []byte(`"`))
	if !found || !closed || bytes.IndexByte(value, '\\') >= 0 {
		c.bad = true
		return nil
	}
	c.rest = rest
	return value
}

// number reads the unsigned number after the text name.
func (c *cursor) number(name string) int64 {
	rest, found := bytes.CutPrefix(c.rest, []byte(name))
	digits := rest
	for i, digit := range rest {
		if digit < '0' || digit > '9' {
			digits = rest[:i]
			break
		}
	}
	value, err := strconv.ParseInt(string(digits), 10, 64)
	if !found || err != nil {
		c.bad = true
		return 0
	}
	c.rest = bytes.TrimPrefix(rest, digits)
	return value
}
