// endAt when the writer trims the zero tail after the reader measures the file.

package audit

import (
	"bytes"
	"testing"
)

func TestEndAtTrimmed(t *testing.T) {
	t.Parallel()
	records := []byte("{\"kind\":\"one\"}\n{\"kind\":\"two\"}\n")
	for _, tc := range []struct {
		name  string
		extra int64
	}{
		{"within one window", 8192},
		{"across windows", MaxRecordBytes + 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := int64(len(records))
			end, err := endAt(bytes.NewReader(records), want+tc.extra)
			if err != nil || end != want {
				t.Fatalf("endAt(end=%d) = (%d, %v), want (%d, nil)", want+tc.extra, end, err, want)
			}
		})
	}
}
