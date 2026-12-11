// An operator command whose one-time secret cannot be written to its output
// fails: the operator never has a usable copy, so success would be false.

package integration

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestOperatorSecretOutputFailureFails(t *testing.T) {
	t.Parallel()
	run := func(e *gatewaytest.Env, command string, args ...string) (int, string) {
		t.Helper()
		// A file opened only for reading refuses every write on each system.
		output, err := os.Open(e.Config)
		if err != nil {
			t.Fatal(err)
		}
		defer output.Close()
		var diagnostics bytes.Buffer
		cmd := exec.Command(gatewaytest.Binaries.Plain, append([]string{command, "--config", e.Config}, args...)...)
		cmd.Env = append(os.Environ(), "GATEWAY_FAULT=")
		cmd.Stdout, cmd.Stderr = output, &diagnostics
		err = cmd.Run()
		exit, failed := errors.AsType[*exec.ExitError](err)
		if err != nil && !failed {
			t.Fatal(err)
		}
		if failed {
			return exit.ExitCode(), diagnostics.String()
		}
		return 0, diagnostics.String()
	}
	t.Run("install", func(t *testing.T) {
		t.Parallel()
		e := gatewaytest.NewEnv(t)
		if code, errs := run(e, "install", "--admin", "root"); code != 1 || !strings.Contains(errs, "secret") {
			t.Errorf("install with an unwritable output: exit %d, %s", code, errs)
		}
	})
	t.Run("enrol", func(t *testing.T) {
		t.Parallel()
		e := gatewaytest.NewEnv(t)
		gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
		if code, errs := run(e, "enrol", "--admin", "lead", "--permissions", "read"); code != 1 || !strings.Contains(errs, "secret") {
			t.Errorf("enrol with an unwritable output: exit %d, %s", code, errs)
		}
	})
}
