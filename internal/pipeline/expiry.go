// Typed min-heap of rate counters ordered by removable time, so sweeps visit
// only counters they remove without interface boxing or unchecked assertions.

package pipeline

import "slices"

// expiryQueue orders counters by the time they become removable.
type expiryQueue []*counter

func (q expiryQueue) swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index, q[j].index = i, j
}

func (q *expiryQueue) push(c *counter) {
	c.index = len(*q)
	*q = append(*q, c)
	q.up(c.index)
}

func (q *expiryQueue) pop() *counter {
	top := (*q)[0]
	q.remove(0)
	return top
}

func (q *expiryQueue) remove(i int) {
	old := *q
	last := len(old) - 1
	q.swap(i, last)
	*q = slices.Delete(old, last, last+1)
	if i < len(*q) {
		q.fix(i)
	}
}

func (q expiryQueue) fix(i int) {
	if !q.down(i) {
		q.up(i)
	}
}

func (q expiryQueue) up(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		if q[i].removable() >= q[parent].removable() {
			break
		}
		q.swap(i, parent)
		i = parent
	}
}

func (q expiryQueue) down(i int) bool {
	start := i
	for {
		left := 2*i + 1
		if left >= len(q) {
			break
		}
		smallest := left
		if right := left + 1; right < len(q) && q[right].removable() < q[left].removable() {
			smallest = right
		}
		if q[i].removable() <= q[smallest].removable() {
			break
		}
		q.swap(i, smallest)
		i = smallest
	}
	return i > start
}
