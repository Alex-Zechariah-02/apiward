// Asking for help is not a failure: the usage is printed and the command
// exits 0.

package gateway

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestHelpExitsZero(t *testing.T) {
	// Serial: replaces process-wide os.Stdout.
	for _, arg := range []string{"help", "-h", "--help"} {
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout := os.Stdout
		os.Stdout = write
		code := Main([]string{arg})
		os.Stdout = stdout
		write.Close()
		out, err := io.ReadAll(read)
		read.Close()
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 {
			t.Errorf("%s: exit %d, want 0", arg, code)
		}
		if !strings.Contains(string(out), nativeUsage) {
			t.Errorf("%s: usage not printed: %q", arg, out)
		}
	}
}
