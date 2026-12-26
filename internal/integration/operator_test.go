// Operator commands of the native gateway: arguments, paths and deployment
// ownership.

package integration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestNativeOperatorArguments(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	legacy := filepath.Join(e.Dir, "caddy.json")
	if err := os.WriteFile(legacy, legacyCaddyFile(e), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"install"},
		{"install", "--config", e.Config},
		{"enrol", "--config", e.Config, "--admin", "root"},
		{"backup", "--config", e.Config},
		{"restore", "--config", e.Config},
		{"migrate", "--config", e.Config, "extra"},
		{"install", "--config", e.Config, "--admin", "root", "--unknown", "x"},
		{"install", "--config", e.Config, "--config", e.Config, "--admin", "root"},
		{"install", "--config", e.Config, "--admin", "root", "--admin", "other"},
		{"install", "--config", legacy, "--admin", "root"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		cmd := exec.CommandContext(ctx, gatewaytest.Binaries.Plain, args...)
		out, err := cmd.CombinedOutput()
		expired := ctx.Err() != nil
		cancel()
		if expired {
			t.Fatalf("arguments %v: run timed out: %v, output %s", args, err, out)
		}
		if err == nil || cmd.ProcessState.ExitCode() != 1 || len(out) == 0 {
			t.Fatalf("arguments %v: exit %v, output %s", args, err, out)
		}
		if _, err := os.Stat(e.Database); !os.IsNotExist(err) {
			t.Fatalf("invalid arguments created the database: %v", args)
		}
		t.Logf("%v: exit 1, database absent", args)
	}
}

func TestNativeOperatorPaths(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	before := gatewaytest.FileSHA256(t, e.Database)
	for _, output := range []string{
		e.Database, e.AuditLog, e.PublicKey, e.Config,
		e.Database + ".lock",
		filepath.Join(e.Dir, "missing", "backup.db"),
	} {
		if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "backup", "--output", output); code != 1 {
			t.Fatalf("unsafe backup destination %s: exit %d: %s", output, code, out)
		}
		if gatewaytest.FileSHA256(t, e.Database) != before {
			t.Fatal("refused backup changed the live database")
		}
	}
	output := filepath.Join(e.Dir, "unsafe-partial.db")
	if err := os.Link(e.Database, output+".partial"); err != nil {
		t.Fatal(err)
	}
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "backup", "--output", output); code != 1 {
		t.Fatalf("live database substituted as a backup partial: %d %s", code, out)
	}
	if gatewaytest.FileSHA256(t, e.Database) != before {
		t.Fatal("path substitution changed live authority")
	}
	unknown := filepath.Join(e.Dir, "unknown.db.partial")
	if err := os.WriteFile(unknown, []byte("unrelated file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "backup", "--output", filepath.Join(e.Dir, "unknown.db")); code != 1 {
		t.Fatalf("unknown temporary file was accepted: %d %s", code, out)
	}
	if data, err := os.ReadFile(unknown); err != nil || string(data) != "unrelated file" {
		t.Fatal("unrelated temporary file was changed")
	}
}

func TestNativeOperatorOwnership(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	lock, err := store.LockDeployment(e.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	before := gatewaytest.FileSHA256(t, e.Database)
	for _, tc := range []struct {
		command string
		args    []string
	}{
		{"backup", []string{"--output", filepath.Join(e.Dir, "held.db")}},
		{"migrate", nil},
		{"enrol", []string{"--admin", "root", "--permissions", "read"}},
		{"disable", []string{"--admin", gatewaytest.HarnessAdmin}},
	} {
		out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, tc.command, tc.args...)
		if code != 1 {
			t.Fatalf("operator entered an owned deployment: %d %s", code, out)
		}
		if !strings.Contains(out, store.ErrHeld.Error()) || !strings.Contains(out, filepath.Base(e.Database)) {
			t.Fatalf("ownership refusal did not name the held deployment: %s", out)
		}
	}
	if gatewaytest.FileSHA256(t, e.Database) != before {
		t.Fatal("ownership refusals changed the database")
	}
	if _, err := os.Stat(e.AuditLog); !os.IsNotExist(err) {
		t.Fatal("refused operator opened a second audit writer")
	}
}

// An operator command signs its own run as the gateway does: with signing
// on, the log it alone wrote verifies against the deployment's key set, also
// when install creates the key during the command.
func TestOperatorRunVerifiesWithKeys(t *testing.T) {
	t.Parallel()
	installed := gatewaytest.NewEnv(t)
	if err := os.Remove(filepath.Join(filepath.Dir(installed.Database), gatewaytest.IdentityFile)); err != nil {
		t.Fatal(err)
	}
	if out, code := installed.RunOperator(gatewaytest.Binaries.Plain, nil, "install", "--admin", "root"); code != 0 || !strings.Contains(out, "created the identity assertion key") {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	verifyOperatorRun(t, installed)
	seeded := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, seeded.Database, seeded.ProtectedPolicy(), gatewaytest.SeedOptions{})
	if out, code := seeded.RunOperator(gatewaytest.Binaries.Plain, nil, "backup", "--output", filepath.Join(seeded.Dir, "backup.db")); code != 0 {
		t.Fatalf("backup: exit %d: %s", code, out)
	}
	verifyOperatorRun(t, seeded)
}

func verifyOperatorRun(t *testing.T, e *gatewaytest.Env) {
	t.Helper()
	if out, err := verifyAudit(e, saveKeySet(t, e, "keys.json")); err != nil {
		t.Fatalf("audit verify of the operator's run: %v\n%s", err, out)
	}
}

// saveKeySet writes the key set the jwks command prints to a file of that name.
func saveKeySet(t *testing.T, e *gatewaytest.Env, name string) string {
	t.Helper()
	keys, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "jwks")
	if code != 0 {
		t.Fatalf("jwks: exit %d: %s", code, keys)
	}
	set := filepath.Join(e.Dir, name)
	if err := os.WriteFile(set, []byte(keys), 0o600); err != nil {
		t.Fatal(err)
	}
	return set
}

// verifyAudit runs audit verify over the log's files with the key set file.
func verifyAudit(e *gatewaytest.Env, set string) (string, error) {
	files := append(e.RotatedAudit(), e.AuditLog)
	out, err := exec.Command(gatewaytest.Binaries.Plain, append([]string{"audit", "verify", "--jwks", set}, files...)...).CombinedOutput()
	return string(out), err
}
