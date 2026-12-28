// The end of an active file that grows while it is read.

package audit

import (
	"errors"
	"strings"
	"testing"
)

type noReader struct{}

func (noReader) ReadAt([]byte, int64) (int, error) { return 0, errors.New("read after the synced end") }

func TestEndBeforeReadsNoFurther(t *testing.T) {
	t.Parallel()
	if end, err := endBefore(noReader{}, 100, 60); end != 60 || err != nil {
		t.Errorf("a file that goes on: %d, %v; want the synced end", end, err)
	}
	cut := "{}\n\x00\x00"
	if end, err := endBefore(strings.NewReader(cut), int64(len(cut)), 60); end != 3 || err != nil {
		t.Errorf("a file that was cut: %d, %v; want 3", end, err)
	}
}
