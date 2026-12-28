// A batch of the security log is what one sync covered: its events, then the
// audit.chain record that ends it, its trailer. The types here are what every
// reader of the log gets of one; reader.go finds the batches of a file, judge.go
// gives each its state, and windows.go does both from the end of a file.

package audit

import "crypto/sha256"

const (
	// writerRecords are those that the writer adds to the events of a batch: the
	// rotation marker, the repair, the loss count, the checkpoint and the trailer.
	writerRecords = 5
	// MaxBatchRecords bounds the records of a batch, each record in parts
	// counted once.
	MaxBatchRecords = BatchSize + writerRecords
	// MaxBatchBytes bounds the bytes of a batch, and so what a reader holds
	// before it has seen a trailer.
	MaxBatchBytes = MaxBatchRecords * MaxRecordBytes
)

// BatchState is what the rules of the log say about a batch by its own bytes,
// the batch before it, the next run and the exclusions.
type BatchState uint8

const (
	// BatchWhole: its trailer fits its bytes and the batch before it.
	BatchWhole BatchState = iota + 1
	// BatchIncomplete: the run or the content ends before a trailer, or the next
	// run names a cut line in it. The writer never confirmed an event of it.
	BatchIncomplete
	// BatchCorrupt: a trailer, a schema or a number does not fit.
	BatchCorrupt
	// BatchExcluded: a recovery took bytes of it out of the log.
	BatchExcluded
	// BatchLegacy: one line of a schema that did not end every batch with a
	// trailer. It counts by itself, unless it is damaged.
	BatchLegacy
	// BatchUnsupported: one line of a schema newer than ReadSchema.
	BatchUnsupported
)

// Trusted reports whether the events of the batch count, in a run that is not broken.
func (s BatchState) Trusted() bool { return s == BatchWhole || s == BatchLegacy }

// Anchor is what the previous head of a whole batch rests on.
type Anchor uint8

const (
	// AnchorChain: the batch before it, or the start of its run.
	AnchorChain Anchor = iota
	// AnchorCheckpoint: the batch before it was not read, and the first
	// checkpoint of this one names the head. Its signature is not checked here.
	AnchorCheckpoint
	// AnchorNone: the batch before it was not read, and nothing names the head.
	AnchorNone
)

// Batch is one batch of a file.
type Batch struct {
	File string // its plain name
	// Start and End are offsets in the uncompressed content.
	Start, End int64
	Run        string // "" when no line tells it
	Schema     int
	State      BatchState
	Reason     string // why it is corrupt
	// Broken: a batch before it in its run is not whole, as far as the reader has
	// read the run. Then it proves nothing, whatever its State. A reader that
	// comes from the end of a file knows no older break. A BatchLegacy rests on
	// no batch before it, so it is never Broken.
	Broken bool
	Anchor Anchor
	// Previous is the head that the trailer builds on, and Head the one that it
	// records. A whole batch has both, without Previous for AnchorNone.
	Previous, Head [sha256.Size]byte
	// Lines are the complete lines before the trailer, and Trailer is nil without one.
	Lines   []Line
	Trailer *Line

	trailer Line
	records int
}

// take adds line to b.
func (b *Batch) take(line *Line) {
	if !line.Damaged && b.Schema == 0 && b.Run == "" {
		b.Run, b.Schema = line.Run, line.Schema
	}
	b.count(line)
	if line.trailer() {
		b.trailer = *line
		b.Trailer = &b.trailer
		return
	}
	b.Lines = append(b.Lines, *line)
}

// count adds the length of line to b.
func (b *Batch) count(line *Line) {
	b.End = line.End
	if line.Control == nil || line.Control.Part <= 1 {
		b.records++
	}
}

// over reports a group of lines that is longer than any batch.
func (b *Batch) over() bool { return b.records > MaxBatchRecords || b.End-b.Start > MaxBatchBytes }

// legacy reports a group of a schema that did not end every batch with a trailer,
// and that has none.
func (b *Batch) legacy() bool {
	found := false
	for i := range b.Lines {
		if b.Lines[i].Schema >= chainSchema {
			return false
		}
		found = found || !b.Lines[i].Damaged
	}
	return found && b.Trailer == nil
}

// startup returns the first lines of b that a start of the gateway or a
// replacement of its file can write before anything else, and whether these are all.
func (b *Batch) startup() (lines []Line, all bool) {
	for i := range b.Lines {
		l := &b.Lines[i]
		if !l.Damaged && (l.Schema > ReadSchema || !startupKind(l.Kind)) {
			return b.Lines[:i], false
		}
	}
	return b.Lines, true
}

// Kinds that only the log itself writes.
const (
	KindReconciled = "audit.reconciled"
	KindUnwritable = "audit.unwritable" // stands for a record that is too large
)

// startupKind reports a kind that can come before the recovery record of a run.
func startupKind(kind string) bool {
	return owingKind(kind) || kind == KindArchived || kind == KindUnwritable || kind == KindReconciled
}

// owingKind reports a kind that a start can write while it still owes outcomes,
// so its time does not show that the gateway served requests again.
func owingKind(kind string) bool {
	switch kind {
	case RequestUnknown, KindRecovered, KindRotated, KindCheckpoint, KindEvicted, KindLoss:
		return true
	}
	return false
}

func (b *Batch) holds(offset int64) bool { return b.Start <= offset && offset < b.End }
