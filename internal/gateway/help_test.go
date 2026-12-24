// Asking for help is not a failure: the usage is printed and the command
// exits 0; a usage that cannot be written is.

package gateway

import (
	"io"
	"log/slog"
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
		if !strings.Contains(string(out), nativeUsage()) {
			t.Errorf("%s: usage not printed: %q", arg, out)
		}
	}
}

func TestHelpWriteFailure(t *testing.T) {
	// Serial: replaces process-wide os.Stdout and os.Stderr.
	dir := t.TempDir()
	closed, err := os.CreateTemp(dir, "stdout")
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := os.CreateTemp(dir, "stderr")
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, logger := os.Stdout, os.Stderr, slog.Default()
	t.Cleanup(func() {
		os.Stdout = stdout
		os.Stderr = stderr
		slog.SetDefault(logger)
		if err := output.Close(); err != nil {
			t.Error(err)
		}
	})
	os.Stdout = closed
	os.Stderr = output
	code := Main([]string{"help"})
	os.Stdout = stdout
	os.Stderr = stderr
	slog.SetDefault(logger)
	if code != exitFailed {
		t.Fatalf("help with stdout closed: exit %d", code)
	}
	if _, err := output.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"msg":"help not written"`) {
		t.Errorf("write failure not logged: %q", data)
	}
}
