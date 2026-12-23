// The assertion-size bound the gateway and Fetch each keep a copy of,
// proven end to end: the Orders service accepts every assertion the
// gateway sends, and the first request whose assertion would exceed the
// bound is refused by the gateway itself, before a service sees it.

package integration

import (
	"net/http"
	"strings"
	"testing"
)

// The path is part of the signed assertion, so a longer path makes a
// longer assertion. Probe GET /orders/detail/ plus n letters x: an answer
// of Orders carries X-Service (404, no such order), Orders' own assertion
// refusal would be a 401, and the gateway's refusal carries no X-Service.
// A binary search finds the greatest n Orders answers: under 4096, and
// refused by the gateway at n+1.
func TestFetchAcceptsEachAssertionSize(t *testing.T) {
	// Serial: the demo stack listens on fixed ports.
	s := startFetchStack(t)
	token := s.login("customer1@fetch.test")
	probe := func(n int) bool {
		t.Helper()
		response, _ := s.e.Exchange("GET", "/orders/detail/"+strings.Repeat("x", n), "application/json", "", "Authorization", "Bearer "+token)
		if response.Header.Get("X-Service") != "orders" {
			return false
		}
		if response.StatusCode == http.StatusUnauthorized {
			t.Fatalf("Orders refused the gateway's assertion for n=%d", n)
		}
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("Orders answered %d for n=%d, want 404", response.StatusCode, n)
		}
		return true
	}
	if !probe(1) {
		t.Fatal("Orders did not answer the shortest path")
	}
	low, high := 1, 4096
	for low < high {
		mid := (low + high + 1) / 2
		if probe(mid) {
			low = mid
		} else {
			high = mid - 1
		}
	}
	if low >= 4096 {
		t.Fatalf("Orders answered n=%d; the gateway refused no size", low)
	}
	if probe(low + 1) {
		t.Fatalf("Orders answered n=%d, one past the greatest it accepts", low+1)
	}
	s.stop(token)
}
