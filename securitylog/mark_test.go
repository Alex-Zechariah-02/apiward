// The loser of two processes that write the ID of one folder.

package securitylog

import (
	"os"
	"testing"
)

func TestSecondIdentityGivesWay(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first, err := placeMark(dir, ".mark")
	if err != nil {
		t.Fatal(err)
	}
	if second, err := placeMark(dir, ".mark"); err != nil || second != first {
		t.Errorf("the second process got %q (%v), want %q, which was there first", second, err, first)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("the folder holds %v (%v), want the ID file alone", entries, err)
	}
}
