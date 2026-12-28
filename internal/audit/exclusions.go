// What a recovery took out of the log. After a failed write or sync the writer
// goes on in a new file, and names there the bytes of the old one that count no
// more. After a crash it names the record that was cut. It does either before its
// run writes an ordinary event, though not always in the first batch or file of
// the run. So whoever reads a file reads the startup sections after it first.

package audit

import (
	"errors"
	"io"
	"maps"
	"math"
	"path/filepath"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// Exclusions holds what the recovery records read so far took out of the files of
// one log. The readers of one operation share it. Use it from one goroutine.
//
// It knows a file by its plain name: a range counts for each of two different
// files that share one.
type Exclusions struct {
	active    string
	spans     map[string][]span
	claims    map[string][]span  // by the file that a record stands in and names itself
	cutAt     map[string][]int64 // the offsets of cut records
	conflicts []Conflict
}

// span is the bytes from from up to to.
type span struct{ from, to int64 }

// toEnd ends a span with its file.
const toEnd = math.MaxInt64

// Conflict is a recovery record that contradicts the log: the range at Offset of
// File, both as the record names them. The range stays excluded.
type Conflict struct {
	File   string
	Offset int64
	Reason string
	// doubt is the file whose records are in doubt: File, or the one that then bore
	// this name. holder is the one that holds the record, when it can be the newer.
	doubt, holder string
}

// Why a recovery record is a conflict.
const (
	conflictRecord   = "the recovery record names no usable range"
	conflictOrder    = "the recovery record names a file that is not an older one of the log"
	conflictAbsent   = "the recovery record names a file that is not there"
	conflictOverlap  = "two recovery records exclude different ranges that overlap"
	conflictBoundary = "the excluded range starts or ends inside a batch"
	conflictExtent   = "the excluded range reaches past the end of the file"
)

// NewExclusions knows of no exclusion yet. active is the path or the name of the
// log's active file. With "" it is not known: a record of a cut line then means
// the file that it stands in, and no other record is checked for the order of
// the files.
func NewExclusions(active string) *Exclusions {
	if active != "" {
		active = filepath.Base(active)
	}
	return &Exclusions{active: active, spans: map[string][]span{}, claims: map[string][]span{}, cutAt: map[string][]int64{}}
}

// Startup takes in the recovery records at the start of content, that of the log
// file of the plain name name, up to the first batch with an event that no start
// writes. more reports that the next newer file matters too: this one has no such
// event, so that the section can go on there, or it holds a recovery record, which
// that file can take out of the log.
//
// Before a file is read, its own section belongs in x, and those of the newer
// files up to the first one that reports no more.
func (x *Exclusions) Startup(content io.Reader, name string) (more bool, err error) {
	return x.startup(content, name, new(source))
}

// startup is Startup that sets what heads tells of s, the file read.
func (x *Exclusions) startup(content io.Reader, name string, s *source) (more bool, err error) {
	r := NewBatchReader(content, name, Link{}, x)
	recovered := false
	for more = true; more; {
		b, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, err
		}
		if b.Start == 0 && len(b.Lines) > 0 {
			s.head = b.Lines[0]
			s.head.Text = nil
		}
		_, more = b.startup()
		s.served = !more && b.authoritative()
		recovered = recovered || slices.ContainsFunc(b.Lines, func(l Line) bool { return l.Kind == KindRecovered })
	}
	for _, at := range x.claims[name] {
		x.exclude(name, at)
	}
	return more || recovered, nil
}

// Absent notes a conflict for each file that a recovery record names and present
// does not know, neither in the log nor as an evicted one.
func (x *Exclusions) Absent(present func(name string) bool) {
	for _, name := range slices.Sorted(maps.Keys(x.spans)) {
		if spans := x.spans[name]; len(spans) > 0 && !present(name) {
			x.conflict(name, spans[0].from, conflictAbsent)
		}
	}
}

// Conflicts are the contradictions found so far, in the order of their discovery.
func (x *Exclusions) Conflicts() []Conflict { return slices.Clone(x.conflicts) }

// collect takes in the recovery records of b, whose events count.
func (x *Exclusions) collect(b *Batch) {
	for i := range b.Lines {
		if b.Lines[i].Kind == KindRecovered {
			x.add(b, &b.Lines[i])
		}
	}
}

// add takes in the recovery record l of b.
func (x *Exclusions) add(b *Batch, l *Line) {
	c := l.Control
	form := recoveryOf(l.Kind, c.File, c.Reason)
	numbered := l.Schema >= numberSchema
	if form == recoverySpace || form == recoveryNone && c.File == "" && !numbered {
		return
	}
	at := span{to: toEnd}
	if c.Offset != nil {
		at.from = *c.Offset
	}
	if form == recoveryTorn && !numbered {
		if x.active != "" && !x.same(b.File, c.File) {
			x.cutAt[c.File] = append(x.cutAt[c.File], at.from)
		}
		return
	}
	if numbered && c.Stop != nil {
		at.to = *c.Stop
	}
	switch {
	case form != recoveryReplaced || at.from < 0 || at.to < at.from || numbered && (c.Offset == nil || c.Stop == nil):
		x.note(Conflict{c.File, at.from, conflictRecord, c.File, b.File})
	case x.same(b.File, c.File):
		// Versions of schema 9 could name the new file after a failed rotation.
		x.note(Conflict{c.File, at.from, conflictOrder, b.File, b.File})
		x.claims[b.File] = append(x.claims[b.File], span{max(at.from, b.End), at.to})
	case !x.older(c.File, b.File):
		x.note(Conflict{c.File, at.from, conflictOrder, c.File, b.File})
		x.exclude(c.File, at)
	default:
		x.exclude(c.File, at)
	}
}

func (x *Exclusions) exclude(file string, at span) {
	if at.from >= at.to || slices.Contains(x.spans[file], at) {
		return
	}
	if slices.ContainsFunc(x.spans[file], at.meets) {
		x.conflict(file, at.from, conflictOverlap)
	}
	x.spans[file] = append(x.spans[file], at)
}

// meets reports whether two spans share a byte.
func (s span) meets(other span) bool { return s.from < other.to && other.from < s.to }

// same reports whether a record in the file in that names name means that file:
// a file bears the name of the active one until it rotates.
func (x *Exclusions) same(in, name string) bool { return name == in || name == x.active }

// older reports whether name is a rotated file of the log from before the file in.
func (x *Exclusions) older(name, in string) bool {
	if x.active == "" {
		return true
	}
	file, rotated := securitylog.Parse(name, x.active)
	if !rotated || file.Packed {
		return false
	}
	holder, rotated := securitylog.Parse(in, x.active)
	return !rotated || securitylog.LowFirst.Compare(file, holder) < 0
}

// excludes reports whether a recovery took bytes of b out of the log.
func (x *Exclusions) excludes(b *Batch) bool {
	return slices.ContainsFunc(x.spans[b.File], span{b.Start, b.End}.meets)
}

// crossed notes each excluded range that covers a part of b only.
func (x *Exclusions) crossed(b *Batch) {
	for _, at := range x.spans[b.File] {
		if at.meets(span{b.Start, b.End}) && (b.Start < at.from || at.to < b.End) {
			x.conflict(b.File, at.from, conflictBoundary)
		}
	}
}

// extent notes each excluded range of file that reaches past size, where its content ends.
func (x *Exclusions) extent(file string, size int64) {
	for _, at := range x.spans[file] {
		if at.from > size || at.to != toEnd && at.to > size {
			x.conflict(file, at.from, conflictExtent)
		}
	}
}

// cut reports whether a record of another file names a cut record in b.
func (x *Exclusions) cut(b *Batch) bool { return slices.ContainsFunc(x.cutAt[b.File], b.holds) }

// names reports whether one of lines, of the same file as b, names a cut record in b.
func (x *Exclusions) names(b *Batch, lines []Line) bool {
	for i := range lines {
		l := &lines[i]
		if l.Kind != KindRecovered || l.Schema >= numberSchema || recoveryOf(l.Kind, l.Control.File, l.Control.Reason) != recoveryTorn {
			continue
		}
		var at int64
		if l.Control.Offset != nil {
			at = *l.Control.Offset
		}
		if b.holds(at) && (x.active == "" || x.same(b.File, l.Control.File)) {
			return true
		}
	}
	return false
}

func (x *Exclusions) conflict(file string, offset int64, reason string) {
	x.note(Conflict{File: file, Offset: offset, Reason: reason, doubt: file})
}

func (x *Exclusions) note(c Conflict) {
	if !slices.Contains(x.conflicts, c) {
		x.conflicts = append(x.conflicts, c)
	}
}
