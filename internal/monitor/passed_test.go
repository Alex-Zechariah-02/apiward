// Files a search has read past are closed before it opens the next one.

package monitor

import "testing"

func TestSearchClosesPassedFiles(t *testing.T) {
	t.Parallel()
	const count = 3
	w, _, _ := packedLog(t, count)
	var used ledger
	used.watch(w)
	if _, err := w.search(t.Context(), nil, Query{}, 100, PageScan); err != nil {
		t.Fatal(err)
	}
	if len(used.opened) != count || used.most != 1 || used.open != 0 {
		t.Errorf("opened %v, %d at once, %d left open; want %d, 1 and none", used.opened, used.most, used.open, count)
	}
}
