// What the drain tests read back from the audit file: the loss count, and
// the kinds of the events written from the held one on, which name what a
// wrong pending count held.

package integration

func lossOf(events []map[string]any) int {
	n := 0
	for _, ev := range events {
		if ev["kind"] == "audit.loss" {
			n += int(ev["lost"].(float64))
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
			kinds[ev["kind"].(string)]++
		}
	}
	return kinds
}
