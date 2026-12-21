// Windows: a folder's disk identity names its volume, so a folder mounted
// from another volume is not taken for its drive's volume, and the space is
// read through that name.

package securitylog

import (
	"strings"
	"testing"
)

func TestOfNamesVolume(t *testing.T) {
	space, err := DiskOf(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(space.ID, `\\?\volume{`) {
		t.Fatalf("disk identity %q is not a volume name", space.ID)
	}
	if space.Total <= 0 || space.Free < 0 || space.Free > space.Total {
		t.Fatalf("space of %q: free %d of %d", space.ID, space.Free, space.Total)
	}
}

// The zero volume GUID names no volume, so a read through it fails.
func TestSpaceOfReadsNamedVolume(t *testing.T) {
	t.Parallel()
	disk, err := DiskOf(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	space, err := spaceOf(disk.ID)
	if err != nil || space.ID != disk.ID || space.Total <= 0 || space.Free < 0 || space.Free > space.Total {
		t.Fatalf("spaceOf(%q) = %+v, %v", disk.ID, space, err)
	}
	if space, err := spaceOf(`\\?\volume{00000000-0000-0000-0000-000000000000}\`); err == nil {
		t.Fatalf("a volume that does not exist read as %+v", space)
	}
}
