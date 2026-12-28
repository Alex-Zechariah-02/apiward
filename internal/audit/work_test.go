// Reading a file of many small runs costs what the file holds, not its square.
package audit

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// TestReaderWorkGrowsWithTheFile reads N and 4N small runs of one file: the
// runs hold only startup records, so every batch gets the startup section
// checked. The larger file must not take more than eight times as long.
func TestReaderWorkGrowsWithTheFile(t *testing.T) {
	// Serial: it measures time.
	runs := func(n int) []byte {
		l := audittest.NewLog(9)
		for range n {
			l.Run(9)
			l.Batch(audittest.Event{Kind: KindReconciled})
		}
		return l.Content()
	}
	read := func(data []byte) (int, time.Duration) {
		r := NewBatchReader(bytes.NewReader(data), audittest.Active, Link{}, NewExclusions(audittest.Active))
		batches := 0
		start := time.Now()
		for {
			_, err := r.Next()
			if errors.Is(err, io.EOF) {
				return batches, time.Since(start)
			}
			if err != nil {
				t.Fatal(err)
			}
			batches++
		}
	}
	const n = 4000
	fastest := func(count int) time.Duration {
		data, took := runs(count), time.Hour
		for range 5 {
			batches, d := read(data)
			if batches != count {
				t.Fatalf("read %d batches, want %d", batches, count)
			}
			took = min(took, d)
		}
		return took
	}
	smallTook, largeTook := fastest(n), fastest(4*n)
	if largeTook > 8*smallTook {
		t.Errorf("%d runs took %v and %d took %v, more than 8 times as long", n, smallTook, 4*n, largeTook)
	}
}
