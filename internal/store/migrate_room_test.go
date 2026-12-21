// The free-space refusal of the auto-vacuum conversion: roomFor refuses
// only a known shortfall; an unknown reading (-1) does not stop it.

package store

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestRoomForRefusesOnlyKnownShortfall(t *testing.T) {
	t.Parallel()
	const need = 100
	for _, tc := range []struct {
		name    string
		space   securitylog.Space
		refused bool
	}{
		{"unknown", securitylog.Space{Free: -1, Total: -1}, false},
		{"empty", securitylog.Space{Free: 0, Total: 1000}, true},
		{"short", securitylog.Space{Free: 99, Total: 1000}, true},
		{"enough", securitylog.Space{Free: 100, Total: 1000}, false},
	} {
		err := roomFor(tc.space, need)
		if (err != nil) != tc.refused {
			t.Errorf("%s: roomFor(%+v, %d) = %v, want refused = %t", tc.name, tc.space, need, err, tc.refused)
		}
	}
}
