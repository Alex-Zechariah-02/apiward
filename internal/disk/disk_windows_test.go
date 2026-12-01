// Windows: a folder's disk identity names its volume, so a folder mounted
// from another volume is not taken for its drive's volume.

package disk

import (
	"strings"
	"testing"
)

func TestOfNamesVolume(t *testing.T) {
	space, err := Of(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(space.ID, `\\?\volume{`) {
		t.Fatalf("disk identity %q is not a volume name", space.ID)
	}
}
