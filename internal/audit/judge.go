// The verdict on one batch by its own bytes and the batch before it.
//
// Schema 9, and the last versions of schema 8: the trailer holds SHA-256(previous
// head, events), and a run starts with a head of zeros. The sequence numbers are
// not compared, as the digest covers them. Schema 10: the trailer also holds the
// previous head, the numbers of the batch and its position, all in the digest.
// A trailer is outside its own digest, so the numbers of a schema 9 trailer are
// compared to the last event's.
//
// A file can start inside a run, with audit.rotated as its first event. Its first
// batch is checked against the head that the older file ends with. When that one
// was not read, the first checkpoint of the batch names the head.

package audit

import (
	"crypto/sha256"
	"slices"
	"strconv"
	"strings"
)

// Link is what a batch leaves for the batch after it in its run, in the same file
// or the next one. The zero Link knows of no batch.
type Link struct {
	run    string
	schema int
	closed bool              // the batch has a trailer
	headed bool              // head and the numbers are of the last trailer of the run
	head   [sha256.Size]byte // the one that trailer records
	number int64             // of its batch, from schema 10 on
	seq    int64             // of that trailer
	broken bool              // a batch of the run is not whole
}

// Why a batch is corrupt.
const (
	reasonLong     = "no trailer within the length of the longest batch"
	reasonOpen     = "the run goes on after a batch without a trailer"
	reasonSchema   = "the schema changes inside the run"
	reasonDamaged  = "a line holds no record"
	reasonTrailer  = "the trailer lacks a field or holds an invalid one"
	reasonDigest   = "the records before this chain record were altered, added or removed"
	reasonHead     = "the chain record has an invalid SHA-256 digest"
	reasonPrevious = "the trailer does not follow the batch before it"
	reasonInside   = "the run does not start here, and its earlier batches are not before it"
	reasonCount    = "the trailer counts other events"
	reasonSequence = "the sequence numbers have a gap"
	reasonPosition = "the trailer names another position"
	reasonParts    = "a record in parts is not complete"
)

// To is what the file that starts with the record first goes on from, when l is
// that of the file before it. When first names a file after that one and nobody
// read it, first's file stands by itself.
func (l Link) To(first *Line, read bool) Link {
	if first.Kind == KindRotated && first.Control.File != "" && !read && first.Seq > l.seq {
		return Link{}
	}
	return l
}

// link describes b, which comes after the batch that before describes.
func (b *Batch) link(before Link) Link {
	if b.Trailer != nil {
		return b.Trailer.link()
	}
	before.closed = false
	if !b.told() {
		return before
	}
	if b.Run != before.run {
		before = Link{run: b.Run}
	}
	before.schema = b.Schema
	return before
}

// told reports whether a line of b holds a record.
func (b *Batch) told() bool {
	return b.Trailer != nil || slices.ContainsFunc(b.Lines, func(l Line) bool { return !l.Damaged })
}

// link describes the batch that l ends.
func (l *Line) link() Link {
	head, headed := headOf(l.Control.Digest)
	return Link{run: l.Run, schema: l.Schema, closed: true, headed: headed, head: head, number: l.Control.Batch, seq: l.Seq}
}

// judge is the verdict on b after the batch that before describes. events are the
// bytes before its trailer.
func (b *Batch) judge(before Link, events []byte) (BatchState, string) {
	goesOn := b.Run != "" && b.Run == before.run
	switch {
	case goesOn && b.Schema != before.schema:
		return BatchCorrupt, reasonSchema
	case b.Schema > ReadSchema:
		return BatchUnsupported, ""
	case b.Trailer == nil:
		if slices.ContainsFunc(b.Lines, func(l Line) bool { return l.Damaged }) {
			return BatchCorrupt, reasonDamaged
		}
		return BatchIncomplete, ""
	}
	reason := b.uneven()
	switch {
	case reason != "":
	case goesOn && before.closed && !before.headed:
		reason = reasonPrevious
	case b.Schema < numberSchema:
		reason = b.chain(before, goesOn, events)
	default:
		reason = b.number(before, goesOn, events)
	}
	if reason != "" {
		return BatchCorrupt, reason
	}
	return BatchWhole, ""
}

// judge is the verdict on a line that is a batch of its own, after the batch that
// before describes.
func (l *Line) judge(before Link) (BatchState, string) {
	switch {
	case l.Damaged:
		return BatchCorrupt, reasonDamaged
	case l.trailer() || chained(l.Schema):
		return BatchCorrupt, reasonLong
	case l.Run != "" && l.Run == before.run && l.Schema != before.schema:
		return BatchCorrupt, reasonSchema
	}
	return BatchLegacy, ""
}

// uneven is why the lines of b do not make one batch, or "".
func (b *Batch) uneven() string {
	if len(b.Lines) == 0 {
		return reasonDigest
	}
	for i := range b.Lines {
		if b.Lines[i].Damaged {
			return reasonDamaged
		}
		if b.Lines[i].Schema != b.Trailer.Schema {
			return reasonSchema
		}
		if b.Lines[i].Run != b.Trailer.Run {
			return reasonTrailer
		}
	}
	return ""
}

// inside reports that the file can start inside the run of b. A run that this file
// starts has sequence number 1, or goes on from the numbers of the run that it
// replaced.
func (b *Batch) inside() bool {
	return b.Start == 0 && len(b.Lines) > 0 && b.Lines[0].Kind == KindRotated && b.Lines[0].Seq != 1
}

// named is the head that the first checkpoint of b names. found is false
// without one.
func (b *Batch) named() (head [sha256.Size]byte, found bool) {
	for i := range b.Lines {
		if b.Lines[i].Kind == KindCheckpoint {
			return headOf(b.Lines[i].Control.Digest)
		}
	}
	return head, false
}

// chain is why b, of schema 9 or older, does not fit, or "".
func (b *Batch) chain(before Link, goesOn bool, events []byte) string {
	want, valid := headOf(b.Trailer.Control.Digest)
	if !valid {
		return reasonHead
	}
	last, numbered := b.Lines[len(b.Lines)-1].Seq, chained(b.Trailer.Schema)
	if (numbered || last != 0 && b.Trailer.Seq != 0) && b.Trailer.Seq != last+1 {
		return reasonSequence
	}
	if (numbered || b.Trailer.identified && b.Trailer.Seq != 0) && !b.Trailer.tied {
		return reasonTrailer
	}
	b.Head = want
	b.Previous, b.Anchor = b.lead(before, goesOn)
	if b.Anchor == AnchorNone || link(b.Previous, events) == want {
		return ""
	}
	if goesOn || b.Anchor == AnchorCheckpoint || !b.inside() {
		return reasonDigest
	}
	b.Anchor = AnchorNone
	return ""
}

// lead is the head that b, of schema 9 or older, goes on from: that of the batch
// before it, or the one that its first checkpoint names when the file can start
// inside the run, or that of a new run.
func (b *Batch) lead(before Link, goesOn bool) (head [sha256.Size]byte, rests Anchor) {
	if goesOn {
		if !before.closed {
			return head, AnchorNone
		}
		return before.head, AnchorChain
	}
	if named, found := b.named(); found && b.inside() && named != head {
		return named, AnchorCheckpoint
	}
	return head, AnchorChain
}

// number is why the schema 10 batch b does not fit, or "".
func (b *Batch) number(before Link, goesOn bool, events []byte) string {
	t := b.Trailer.Control
	previous, linked := headOf(t.Previous)
	head, valid := headOf(t.Digest)
	switch {
	case !valid:
		return reasonHead
	case !linked || !hexadecimal(b.Run, 32) || !b.Trailer.tied || t.Offset == nil || t.Batch < 1 || t.Records < 1 || t.First < 1:
		return reasonTrailer
	case t.Records != int64(len(b.Lines)):
		return reasonCount
	case *t.Offset != b.Start:
		return reasonPosition
	case b.Trailer.Seq-t.Records != t.First || !b.consecutive(t.First):
		return reasonSequence
	}
	b.Previous, b.Head = previous, head
	misplaced := b.placed(before, goesOn)
	switch {
	case numberedDigest(previous, events, b.Run, t) != head:
		return reasonDigest
	case !b.together():
		return reasonParts
	}
	return misplaced
}

// placed is why b, whose own numbers fit, does not follow before, or "".
func (b *Batch) placed(before Link, goesOn bool) string {
	t := b.Trailer.Control
	fits := t.Batch == 1 && t.First == 1 && b.Previous == [sha256.Size]byte{} && !goesOn
	if goesOn && before.closed && before.headed {
		fits = t.Batch-1 == before.number && t.First-1 == before.seq && b.Previous == before.head
	} else if t.Batch > 1 {
		if !b.inside() {
			return reasonInside
		}
		named, found := b.named()
		b.Anchor = AnchorNone
		if found && !goesOn {
			b.Anchor = AnchorCheckpoint
		}
		fits = t.First > 1 && (!found || named == b.Previous)
	}
	if !fits {
		return reasonPrevious
	}
	return ""
}

// consecutive reports whether the lines of b are numbered from first on.
func (b *Batch) consecutive(first int64) bool {
	for i := range b.Lines {
		if b.Lines[i].Seq != first+int64(i) || !b.Lines[i].tied {
			return false
		}
	}
	return true
}

// numberedDigest is the digest of a schema 10 batch: its previous head, its events
// and the numbers of its trailer.
func numberedDigest(previous [sha256.Size]byte, events []byte, run string, t *Control) (out [sha256.Size]byte) {
	numbers := []byte("apiward batch\n" + run + "\n")
	for _, n := range [...]int64{t.Batch, t.Records, t.First, *t.Offset} {
		numbers = append(strconv.AppendInt(numbers, n, 10), '\n')
	}
	sum := sha256.New()
	sum.Write(previous[:])
	sum.Write(events)
	sum.Write(numbers)
	sum.Sum(out[:0])
	return out
}

// headOf reads a digest as the writer writes it.
func headOf(text string) ([sha256.Size]byte, bool) {
	if !hexadecimal(text, 2*sha256.Size) {
		return [sha256.Size]byte{}, false
	}
	return parseDigest(text)
}

// hexadecimal reports whether text is size lowercase hexadecimal digits.
func hexadecimal(text string, size int) bool {
	return len(text) == size && strings.Trim(text, "0123456789abcdef") == ""
}
