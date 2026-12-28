// Count independent submissions and validate consecutive multipart records.
package audit

// together reports whether every record in parts has all of them in b, one after the other.
func (b *Batch) together() bool {
	type group struct {
		kind, id    string
		part, parts int64
	}
	var last group // the part before, zero outside a record in parts
	seen := map[string]bool{}
	events := 0
	for i := range b.Lines {
		var now group
		if c := b.Lines[i].Control; c != nil && (c.Part != 0 || c.Parts != 0) {
			now = group{b.Lines[i].Kind, c.Delivery + "/" + c.Summary, c.Part, c.Parts}
		}
		if last.part < last.parts {
			last.part++
			if now != last {
				return false
			}
			continue
		}
		switch b.Lines[i].Kind {
		case KindCheckpoint, KindRotated, KindRecovered:
		default:
			events++
			if events > BatchSize {
				return false
			}
		}
		if now != (group{}) {
			if now.part != 1 || now.parts < 1 || now.id == "/" || seen[now.id] {
				return false
			}
			seen[now.id] = true
		}
		last = now
	}
	return last.part == last.parts
}
