// What Rename asks MoveFileExW for: the extended-length form, without which it
// fails on a long plain path where Windows long paths are not enabled (the
// default), and a replacement that is on disk when the call returns.

package filecheck

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestExtendedPrefixesOnlyLongPaths(t *testing.T) {
	long := `C:\` + strings.Repeat("d", longPath-len(`C:\`))
	short := long[:longPath-1]
	cases := []struct{ path, want string }{
		{`C:\short\name`, `C:\short\name`},
		{short, short},
		{long, `\\?\` + long},
		{`\\?\` + long, `\\?\` + long},
		{`\\server\share\` + strings.Repeat("d", longPath), `\\?\UNC\server\share\` + strings.Repeat("d", longPath)},
	}
	for _, c := range cases {
		got, err := extended(c.path)
		if err != nil || got != c.want {
			t.Errorf("extended(%q) = %q, %v; want %q", c.path, got, err, c.want)
		}
	}
}

// Without WRITE_THROUGH the rename still succeeds, but a power loss can undo it.
func TestRenameAsksForDurableReplacement(t *testing.T) {
	t.Parallel()
	var asked uint32
	err := move("old", "new", windows.MOVEFILE_REPLACE_EXISTING, func(_, _ *uint16, flags uint32) error {
		asked = flags
		return nil
	})
	const want = windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH
	if err != nil || asked != want {
		t.Fatalf("move asked for flags %#x, %v; want %#x", asked, err, want)
	}
}
