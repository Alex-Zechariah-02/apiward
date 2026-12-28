// Reading a log file from its end, a window at a time. What makes a line the start
// of a batch is in the lines directly before it: a trailer, a line of a newer
// schema, or a line of another run. A window is aligned to the first such place
// in it, and grows when it has none. The forward reader does the rest, and reads
// on after the window as far as a verdict needs it.

package audit

import (
	"bytes"
	"errors"
	"io"
	"math"
	"slices"
)

// maxWindow is as far back as a batch can start, with the end of the line before
// it and a trailer that is not of the window.
const maxWindow = MaxBatchBytes + 2*MaxRecordBytes

// errMost ends a read that would pass the bytes that one window may take.
var errMost = errors.New("more content than one window may read")

// Window is one stretch of a file, read backwards.
type Window struct {
	// Batches are oldest first, and valid until the next window is read.
	Batches []*Batch
	// Next is where the next older window ends: the start of the first batch.
	Next int64
	// Bytes is how much content was read.
	Bytes int64
	// Short: the newest batches and what their verdict needs are more than the
	// window may read. It holds no batch then. Next is where to go on without
	// those batches; with more bytes, the same end can be read again.
	Short bool
}

// BatchWindows reads the batches of one file from its end to its start.
type BatchWindows struct {
	file   io.ReaderAt
	name   string
	size   int64
	before Link
	known  *Exclusions
	data   []byte
	given  []*Batch // those of the window read last
}

// NewBatchWindows reads the first size bytes of file, the uncompressed content of
// the log file of the plain name name. The other arguments are those of
// NewBatchReader. With the same ones, each batch gets the State that a BatchReader
// gives it. Only its Broken can miss a break that no window has reached yet.
func NewBatchWindows(file io.ReaderAt, name string, size int64, before Link, known *Exclusions) *BatchWindows {
	return &BatchWindows{file: file, name: name, size: size, before: before, known: known}
}

// Read returns the batches that start in the last size bytes before end. The batch
// that end lies in comes whole. The window grows until a batch starts in it, and
// reads at most most bytes in all.
func (w *BatchWindows) Read(end, size, most int64) (Window, error) {
	out, _, err := w.read(end, size, most)
	return out, err
}

// Link is what the reader of the next newer file goes on from, and how much
// content was read for it.
func (w *BatchWindows) Link() (Link, int64, error) {
	if w.size == 0 {
		return w.before, 0, nil
	}
	out, r, err := w.read(w.size, MaxRecordBytes, math.MaxInt64)
	if err != nil || r == nil {
		return Link{}, out.Bytes, err
	}
	return r.Link(), out.Bytes, nil
}

func (w *BatchWindows) read(end, size, most int64) (Window, *BatchReader, error) {
	out := Window{Next: end}
	if end > w.size {
		return out, nil, io.ErrUnexpectedEOF
	}
	if end <= 0 {
		return out, nil, nil
	}
	start, err := w.align(&out, end, size, most)
	if err != nil || out.Short || !start.found {
		return out, nil, err
	}
	content := &limitedReader{input: io.NewSectionReader(w.file, end, w.size-end), left: most - out.Bytes}
	r := NewBatchReader(content, w.name, start.before, w.known)
	r.data, r.base, r.fresh = w.data[start.at-(end-int64(len(w.data))):], start.at, true
	r.next, r.spare, w.given = start.at, w.given, nil
	r.group.run, r.group.known, r.group.over = start.before.run, start.over, start.over
	for reached := start.at; reached < end; {
		b, err := r.Next()
		if errors.Is(err, errMost) {
			return Window{Next: r.pending(), Bytes: most, Short: true}, nil, nil
		}
		if err != nil {
			return out, nil, err
		}
		reached = b.End
		out.Batches = append(out.Batches, b)
	}
	out.Next = start.at
	out.Bytes = most - content.left
	w.given = append(slices.Clone(out.Batches), r.spare...)
	return out, r, nil
}

// align loads the content before end into w.data, size bytes of it or more, until
// a batch starts in it. When none can, out gets what is left to say.
func (w *BatchWindows) align(out *Window, end, size, most int64) (batchStart, error) {
	base := end
	if most <= 0 {
		out.Short = true
		return batchStart{}, nil
	}
	limit := min(maxWindow, end, most)
	for size = min(max(size, 1), limit); ; size = min(4*size, limit) {
		out.Bytes = size
		if err := w.load(end-size, base, end); err != nil {
			return batchStart{}, err
		}
		base = end - size
		start := w.start(base)
		if start.found && start.at < end {
			return start, nil
		}
		if size >= maxWindow {
			// No line in reach holds a record.
			out.Batches = []*Batch{{File: w.name, Start: base, End: end, State: BatchCorrupt, Reason: reasonLong}}
			out.Next = base
			return batchStart{}, nil
		}
		if size == limit {
			out.Short, out.Next = true, w.line(base, end)
			return batchStart{}, nil
		}
	}
}

// line is where the first line in w.data that starts there does, or base.
func (w *BatchWindows) line(base, end int64) int64 {
	if base == end {
		return base
	}
	if at := base + int64(bytes.IndexByte(w.data, '\n')+1); at < end {
		return at
	}
	return base
}

// limitedReader ends with errMost after left bytes, when input has more.
type limitedReader struct {
	input io.Reader
	left  int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	n, err := l.input.Read(p[:min(int64(len(p)), l.left)])
	if n == 0 && err == nil && l.left == 0 && len(p) > 0 {
		return 0, errMost
	}
	l.left -= int64(n)
	return n, err
}

// load makes w.data the content from from to end. It holds the content from base on already.
func (w *BatchWindows) load(from, base, end int64) error {
	size := end - from
	data := w.data
	if int64(cap(data)) < size {
		data = make([]byte, size, size+2*searchAhead)
	}
	data = data[:size]
	copy(data[base-from:], w.data[:end-base])
	if err := readAt(w.file, data[:base-from], from); err != nil {
		return err
	}
	w.data = data
	return nil
}

// batchStart is where a batch starts whatever is before the content at hand.
type batchStart struct {
	at     int64
	before Link
	over   bool // inside a group that is longer than any batch
	found  bool
}

// start finds the first place in w.data, the content from offset base on.
func (w *BatchWindows) start(base int64) batchStart {
	if base == 0 {
		return batchStart{before: w.before, found: true}
	}
	data := w.data
	cut := bytes.IndexByte(data, '\n') + 1 // the first line can have a part before data
	if cut == 0 {
		return batchStart{}
	}
	at := base + int64(cut)
	var group Batch     // from the first line on that holds a record
	var last, line Line // last is the newest line that does
	for known := false; ; {
		data = data[cut:]
		cut = bytes.IndexByte(data, '\n') + 1
		if cut == 0 {
			return batchStart{}
		}
		line.decode(data[:cut-1], at, int64(cut), last.Run)
		at = line.End
		newer := !line.Damaged && line.Schema > ReadSchema
		if known && !line.Damaged && !line.trailer() && (newer || line.Run != last.Run) {
			return batchStart{at: line.Start, before: Link{run: last.Run, schema: last.Schema}, found: true}
		}
		if line.trailer() {
			return batchStart{at: at, before: line.link(), found: true}
		}
		if newer {
			return batchStart{at: at, before: Link{run: line.Run, schema: line.Schema}, found: true}
		}
		if !line.Damaged {
			if !known {
				group.Start = line.Start
			}
			last, known = line, true
		}
		group.count(&line)
		if !known {
			group.records = 0
		} else if group.over() {
			return batchStart{at: at, before: Link{run: last.Run, schema: last.Schema}, over: true, found: true}
		}
	}
}
