// Reading the batches of one security log file forward, in bounded memory.
//
// The reader gathers lines into a group until a trailer, another run, a line of a
// newer schema or the end of the content, and judges the group. A group longer
// than any batch is given up: from its first line to the next such place each
// line is a batch of its own. So is each line of an older schema that has no
// trailers.
//
// The startup section of the next run can name a line that a crash cut in the last
// batch of a run. So the reader reads that section before it returns this batch.

package audit

import (
	"bytes"
	"errors"
	"io"
)

// readAhead is the reader's first buffer, and searchAhead what a reader of
// windows adds to a window at first.
const (
	readAhead   = 4 * MaxRecordBytes
	searchAhead = MaxRecordBytes
)

// BatchReader reads the batches of one file, oldest first.
type BatchReader struct {
	input io.Reader
	name  string
	known *Exclusions
	// data is the content from offset base on, as far as it is read and still
	// needed. fresh: it is never written over, as returned batches point into it.
	data  []byte
	base  int64
	fresh bool

	next  int64 // where the first line in no group yet starts
	line  Line  // that line, when held is set
	held  bool
	run   string // of the last line that holds a record
	split bool   // next is inside a line too long to hold

	group struct {
		start int64
		run   string
		known bool // a line has told the run
		over  bool // it was given up
	}
	apart []Line // the lines of a group that was given up, still to come
	link  Link   // of the last batch gathered
	ended bool

	queue    []*Batch // gathered and not returned
	startups int      // of the batches after queue[0], those known all-startup and following it
	cuts     []claim  // records of a cut line in queued batches, ordered by the offset they name
	spare    []*Batch // of a window read before, to use again
	last     *Batch   // returned last
	past     string   // the run of the last batch returned that has one
	broken   string   // the run of a batch returned that is not whole
	err      error
}

// NewBatchReader reads content, the uncompressed content of the log file of the
// plain name name. before is the Link of the older file, or the zero Link when it
// was not read. known holds the exclusions of the startup sections of this file
// and the next newer one (Exclusions.Startup); the reader adds those that it
// reads.
func NewBatchReader(content io.Reader, name string, before Link, known *Exclusions) *BatchReader {
	r := &BatchReader{input: content, name: name, known: known, link: before, past: before.run}
	if before.broken {
		r.broken = before.run
	}
	return r
}

// Next returns the next batch, valid until the next call, or io.EOF after the
// last one. After an error it returns the same error.
func (r *BatchReader) Next() (*Batch, error) {
	if r.err != nil {
		return nil, r.err
	}
	goesOn, err := r.ready()
	if err != nil {
		r.err = err
		return nil, err
	}
	b := r.queue[0]
	r.settle(b, goesOn)
	r.queue = r.queue[1:]
	if r.startups > 0 {
		r.startups--
	}
	r.last = b
	return b, nil
}

// Link is what the reader of the next newer file goes on from. It is complete
// once Next has returned io.EOF.
func (r *BatchReader) Link() Link {
	l := r.link
	l.broken = l.run != "" && l.run == r.broken
	return l
}

// gather puts the next batch in the queue, or sets ended.
func (r *BatchReader) gather() error {
	b := &Batch{}
	switch last := len(r.spare) - 1; {
	case r.last != nil && !r.fresh:
		b, r.last = r.last, nil
	case last >= 0:
		b, r.spare = r.spare[last], r.spare[:last]
	}
	*b = Batch{File: r.name, Start: r.next, End: r.next, Lines: b.Lines[:0]}
	if len(r.apart) > 0 {
		r.single(b)
		return nil
	}
	r.group.start, r.group.known = r.next, r.group.known && r.group.over
	for {
		found, err := r.peek()
		if err != nil {
			return err
		}
		if !found {
			return r.finish(b)
		}
		l := &r.line
		// Damaged lines alone tell no run: whatever follows is judged without them.
		apart := !r.group.known && b.End > b.Start && !l.trailer()
		if !l.Damaged && (apart || l.Schema > ReadSchema || r.group.known && l.Run != r.group.run && !l.trailer()) {
			r.group.over, r.group.known = false, false
			if b.End > b.Start {
				break
			}
		}
		r.held, r.next = false, l.End
		if !l.Damaged {
			r.group.run, r.group.known = l.Run, true
		}
		b.take(l)
		if r.group.over || b.over() {
			r.group.over = !l.trailer()
			r.scatter(b)
			return nil
		}
		if l.trailer() || !l.Damaged && l.Schema > ReadSchema {
			break
		}
	}
	r.conclude(b)
	return nil
}

// finish ends b with the content.
func (r *BatchReader) finish(b *Batch) error {
	if b.legacy() {
		r.scatter(b) // an incomplete line after it is a batch of its own
		return nil
	}
	b.End = r.reach()
	r.next = b.End
	if b.End == b.Start {
		r.ended = true
		r.known.extent(r.name, b.End)
		return nil
	}
	r.conclude(b)
	return nil
}

// conclude judges the group b and puts it in the queue.
func (r *BatchReader) conclude(b *Batch) {
	if b.legacy() {
		r.scatter(b)
		return
	}
	var events []byte
	if b.Trailer != nil {
		events = r.data[b.Start-r.base : b.Trailer.Start-r.base]
	}
	b.State, b.Reason = b.judge(r.link, events)
	r.push(b)
}

// scatter makes each line of b a batch of its own, with b as the first.
func (r *BatchReader) scatter(b *Batch) {
	r.apart = append(r.apart[:0], b.Lines...)
	if b.Trailer != nil {
		r.apart = append(r.apart, b.trailer)
	}
	r.single(b)
}

// single puts the next line of a scattered group in the queue, as b.
func (r *BatchReader) single(b *Batch) {
	l := r.apart[0]
	r.apart = r.apart[1:]
	*b = Batch{File: r.name, Start: l.Start, Lines: b.Lines[:0]}
	b.take(&l)
	b.State, b.Reason = l.judge(r.link)
	r.push(b)
}

func (r *BatchReader) push(b *Batch) {
	r.link = b.link(r.link)
	r.claim(b)
	r.queue = append(r.queue, b)
}

// peek decodes the next line into r.line. It reports false when no complete one is left.
func (r *BatchReader) peek() (bool, error) {
	if r.held {
		return true, nil
	}
	size, whole := 0, false
	for searched := 0; size == 0; {
		rest := r.data[r.next-r.base:]
		if cut := bytes.IndexByte(rest[searched:], '\n'); cut >= 0 {
			size, whole = searched+cut+1, true
			break
		}
		if len(rest) > MaxBatchBytes {
			size = len(rest) // a line that nothing can hold comes in pieces
			break
		}
		searched = len(rest)
		if err := r.fill(); errors.Is(err, io.EOF) {
			return false, nil
		} else if err != nil {
			return false, err
		}
	}
	if whole && !r.split {
		r.line.decode(r.data[r.next-r.base:][:size-1], r.next, int64(size), r.run)
	} else {
		r.line = Line{Start: r.next, End: r.next + int64(size), Damaged: true}
	}
	r.split = !whole
	if !r.line.Damaged {
		r.run = r.line.Run
	}
	r.held = true
	return true, nil
}

// fill reads more content. When the buffer is full, it first drops what is
// before the batches still to be returned.
func (r *BatchReader) fill() error {
	if cap(r.data)-len(r.data) < MaxRecordBytes {
		needed := r.pending()
		kept := r.data[needed-r.base:]
		switch {
		case r.fresh:
			r.data = append(make([]byte, 0, len(kept)+max(len(kept), searchAhead)), kept...)
		case len(kept) > cap(r.data)/2 || cap(r.data) == 0:
			r.data = append(make([]byte, 0, max(2*len(kept), readAhead)), kept...)
		default:
			r.data = r.data[:copy(r.data, kept)]
		}
		r.base = needed
	}
	free := r.data[len(r.data):cap(r.data)]
	if r.fresh {
		free = free[:min(len(free), searchAhead)]
	}
	n, err := io.ReadAtLeast(r.input, free, 1)
	r.data = r.data[:len(r.data)+n]
	return err
}

// pending is where the oldest batch starts that was not returned yet.
func (r *BatchReader) pending() int64 {
	if len(r.queue) > 0 {
		return r.queue[0].Start
	}
	return r.group.start
}

// reach is where the content read so far ends.
func (r *BatchReader) reach() int64 { return r.base + int64(len(r.data)) }

// text returns the bytes of l without its newline.
func (r *BatchReader) text(l *Line) []byte {
	return r.data[l.Start-r.base : l.End-r.base-1]
}
