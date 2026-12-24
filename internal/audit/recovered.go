// The forms of an audit.recovered record. They share one kind, so each form
// has one constructor here, and the reader tells them apart with recoveryOf.

package audit

// reasonSpace fills the Reason field of the record written when space returns.
const reasonSpace = "storage_space"

// recovery is the form of an audit.recovered record.
type recovery uint8

const (
	// recoveryNone: another kind, or a damaged record.
	recoveryNone recovery = iota
	// recoveryTorn: File holds an incomplete record at Offset.
	recoveryTorn
	// recoverySpace: writing resumed in the same file.
	recoverySpace
	// recoveryReplaced: File was replaced, and its synced records end at Offset.
	recoveryReplaced
)

func tornRecord(file string, offset int64) Event {
	return Event{Kind: KindRecovered, File: file, Offset: offset}
}

func spaceRecord() Event {
	return Event{Kind: KindRecovered, Reason: reasonSpace}
}

// replacedRecord names why file was replaced; reason is never empty.
func replacedRecord(reason, file string, end int64) Event {
	return Event{Kind: KindRecovered, Reason: reason, File: file, Offset: end}
}

// recoveryOf is the form of a stored record with these fields.
func recoveryOf(kind, file, reason string) recovery {
	switch {
	case kind != KindRecovered:
		return recoveryNone
	case file != "" && reason == "":
		return recoveryTorn
	case file != "":
		return recoveryReplaced
	case reason != "":
		return recoverySpace
	}
	return recoveryNone
}
