// What the drain tests read back from the audit file: the loss count, and
// the kinds of the events written from the held one on, which name what a
// wrong pending count held.

package integration

import (
	"math"
	"testing"
)

func lossOf(t testing.TB, events []map[string]any) int {
	t.Helper()
	n := 0
	for _, ev := range events {
		if ev["kind"] == "audit.loss" {
			lost, ok := ev["lost"].(float64)
			if !ok || lost < 0 || lost != math.Trunc(lost) {
				t.Fatalf("audit.loss lost field %v is not a count", ev["lost"])
			}
			n += int(lost)
		}
	}
	return n
}

// kindsFrom counts the kinds of the events from the one with request ID held on.
func kindsFrom(events []map[string]any, held string) map[string]int {
	kinds := map[string]int{}
	from := false
	for _, ev := range events {
		from = from || ev["request_id"] == held
		if from {
			if kind, ok := ev["kind"].(string); ok {
				kinds[kind]++
			}
		}
	}
	return kinds
}
