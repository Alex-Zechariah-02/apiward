// Physical record identities in file order.

package audit

import "strconv"

// seal numbers e as the next record in file order; only the writer calls it.
func (p *prepared) seal(e *Event) {
	p.seq++
	e.Seq = p.seq
	e.ID = p.boot + "-" + strconv.FormatUint(p.seq, 10)
}
