//go:build unix

// Whoever reads the gateway's stderr can end first, and the gateway goes on.

package gateway

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// The refusal of a missing configuration file is a line on stderr: a gateway that
// its write ended would report a signal instead of an exit status.
func TestClosedStderrEndsNoGateway(t *testing.T) {
	t.Parallel()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), gatewaytest.Binaries.Plain, "run", "--config", filepath.Join(t.TempDir(), "missing.json"))
	cmd.Env = gatewaytest.ChildEnv()
	cmd.Stderr = write
	err = cmd.Run()
	if closing := write.Close(); closing != nil {
		t.Fatal(closing)
	}
	exit, ended := errors.AsType[*exec.ExitError](err)
	if !ended || exit.ExitCode() != exitFailed {
		t.Errorf("run with a closed stderr: %v, want exit status %d", err, exitFailed)
	}
}
