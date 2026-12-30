// Resolve end-of-run repairs and exclusions before returning a batch.
package audit

import (
	"cmp"
	"io"
	"slices"
)

// ready gathers the next batch, and the startup section after it when it is the
// last batch of its run. goesOn reports that it is not.
func (r *BatchReader) ready() (goesOn bool, err error) {
	if found, err := r.has(0); err != nil || !found {
		return false, cmp.Or(err, io.EOF)
	}
	b := r.queue[0]
	goesOn, err = r.goesOn(b)
	if err != nil || goesOn || b.State == BatchIncomplete || b.State == BatchUnsupported || b.Reason == reasonLong || len(r.apart) > 0 {
		return goesOn, err
	}
	for i := r.startups + 1; ; i++ {
		if found, err := r.has(i); err != nil || !found {
			return false, err
		}
		if _, all := r.queue[i].startup(); !all || !r.queue[i].follows(b) {
			return false, nil
		}
		r.startups = i
	}
}

// has gathers until the queue holds a batch at i, and reports whether it does.
func (r *BatchReader) has(i int) (bool, error) {
	for len(r.queue) <= i && !r.ended {
		if err := r.gather(); err != nil {
			return false, err
		}
	}
	return len(r.queue) > i, nil
}

// goesOn reports whether the line after b, the first batch of the queue, is of
// the run of b. A cut line is always the last one of its run.
func (r *BatchReader) goesOn(b *Batch) (bool, error) {
	switch {
	case b.Run == "":
		return false, nil
	case len(r.queue) > 1:
		return r.queue[1].Run == b.Run, nil
	case len(r.apart) > 0:
		return !r.apart[0].Damaged && r.apart[0].Run == b.Run, nil
	}
	found, err := r.peek()
	return found && !r.line.Damaged && r.line.Run == b.Run, err
}

// follows reports whether b, a batch after end in the same file, can belong to
// the start of the runs after the one of end.
func (b *Batch) follows(end *Batch) bool {
	return (end.Run == "" || b.Run != end.Run) && b.End-end.End <= MaxBatchBytes
}

// claim is a record of a cut line in the startup lines of a queued batch, by
// the offset it names.
type claim struct {
	after *Batch // the batch holding the record
	at    int64  // the offset the record names
}

// claim takes in the records of a cut line that the startup lines of b, just
// queued, hold. A cut line stands before its record, so another offset is left
// out: each claim kept then belongs to a batch that is still queued.
func (r *BatchReader) claim(b *Batch) {
	lines, _ := b.startup()
	for i := range lines {
		l := &lines[i]
		if l.Kind != KindRecovered || l.Schema >= numberSchema || recoveryOf(l.Kind, l.Control.File, l.Control.Reason) != recoveryTorn {
			continue
		}
		var at int64
		if l.Control.Offset != nil {
			at = *l.Control.Offset
		}
		if at >= b.Start {
			continue
		}
		// After those of the same offset, which then stay in place.
		pos, _ := slices.BinarySearchFunc(r.cuts, at+1, func(x claim, at int64) int { return cmp.Compare(x.at, at) })
		r.cuts = slices.Insert(r.cuts, pos, claim{after: b, at: at})
	}
}

// cut reports whether the start of the next run names a cut line in b, the first
// batch of the queue.
func (r *BatchReader) cut(b *Batch) bool {
	for len(r.cuts) > 0 && r.cuts[0].at < b.Start {
		r.cuts = r.cuts[1:]
	}
	for _, c := range r.cuts {
		if c.at >= b.End {
			break
		}
		if !c.after.State.Trusted() || r.known.excludes(c.after) || !r.reaches(b, c.after) {
			continue
		}
		lines, _ := c.after.startup()
		if r.known.names(b, lines) {
			return true
		}
	}
	return false
}

// reaches reports whether after's records can apply to b: it and each batch
// between them follow b. Those between are startup lines only, as ready gathers
// no batch after one with others.
func (r *BatchReader) reaches(b, after *Batch) bool {
	for _, x := range r.queue[1:] {
		if !x.follows(b) {
			return false
		}
		if x == after {
			return true
		}
	}
	return false
}

// settle gives b, the first batch of the queue, its last state. goesOn reports
// that its run does.
func (r *BatchReader) settle(b *Batch, goesOn bool) {
	for i := range b.Lines {
		b.Lines[i].Text = r.text(&b.Lines[i])
	}
	if b.Trailer != nil {
		b.Trailer.Text = r.text(b.Trailer)
	}
	switch {
	case b.State != BatchUnsupported && (r.known.cut(b) || r.cut(b)):
		// Before an exclusion: the newline that ended the cut line can lie in one.
		b.State, b.Reason = BatchIncomplete, ""
	case r.known.excludes(b):
		b.State, b.Reason = BatchExcluded, ""
		r.known.crossed(b)
	case b.State == BatchIncomplete && goesOn:
		b.State, b.Reason = BatchCorrupt, reasonOpen
	}
	// A line of a schema without trailers never rested on the line before it.
	b.Broken = b.Run != "" && b.Run == r.broken && b.State != BatchLegacy
	if b.Run != "" {
		r.past = b.Run
	}
	if b.State.Trusted() && !b.Broken {
		r.known.collect(b)
	} else {
		r.broken = r.past
	}
}
