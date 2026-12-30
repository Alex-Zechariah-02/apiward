// The trailer of a schema 9 batch is outside its own digest: its numbers are
// checked against the last event of the batch.
package audit

import (
	"bytes"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// TestTrailerSequence changes fields of a schema 9 trailer without touching the
// digest: the batch must still be reported.
func TestTrailerSequence(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		changes map[string]string
		reason  string
	}{
		"the sequence alone": {map[string]string{
			`"seq":2,"kind":"audit.chain"`: `"seq":1,"kind":"audit.chain"`,
		}, reasonSequence},
		"sequence and id": {map[string]string{
			`"seq":2,"kind":"audit.chain"`:    `"seq":1,"kind":"audit.chain"`,
			`"event_id":"0000000000000001-2"`: `"event_id":"0000000000000001-1"`,
		}, reasonSequence},
		"no sequence": {map[string]string{
			`"seq":2,"kind":"audit.chain"`: `"kind":"audit.chain"`,
		}, reasonSequence},
		"sequence and id of zero": {map[string]string{
			`"seq":2,"kind":"audit.chain"`:    `"seq":0,"kind":"audit.chain"`,
			`"event_id":"0000000000000001-2"`: `"event_id":"0000000000000001-0"`,
		}, reasonSequence},
		"the id alone": {map[string]string{
			`"event_id":"0000000000000001-2"`: `"event_id":"0000000000000001-3"`,
		}, reasonTrailer},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := audittest.NewLog(9)
			l.Batch(audittest.Admitted("a"))
			data := l.Content()
			for old, new := range tc.changes {
				data = bytes.Replace(data, []byte(old), []byte(new), 1)
			}
			compareReaders(t, data, audittest.Active, Link{}, NewExclusions(""), BatchCorrupt)
			b, err := NewBatchReader(bytes.NewReader(data), audittest.Active, Link{}, NewExclusions("")).Next()
			if err != nil || b.Reason != tc.reason {
				t.Fatalf("%+v %v", b, err)
			}
		})
	}
}
