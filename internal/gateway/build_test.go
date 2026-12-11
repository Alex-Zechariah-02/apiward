// Build information in the version command and the command line's module wiring.

package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/admin"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/module"
)

type probe struct{}

func (probe) Info() module.Info {
	return module.Info{ID: "cli_probe", Phase: module.Validate}
}

func (probe) Compile(module.Operation, json.RawMessage) (module.Check, error) {
	return nil, nil
}

func capture(t *testing.T, stream **os.File, run func() int) (int, string) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := *stream
	*stream = write
	defer func() { *stream = saved }()
	var output bytes.Buffer
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(&output, read)
		copied <- err
	}()
	code := run()
	*stream = saved
	closeErr := write.Close()
	copyErr := <-copied
	readErr := read.Close()
	if closeErr != nil || copyErr != nil || readErr != nil {
		t.Fatalf("capture: close write %v, copy %v, close read %v", closeErr, copyErr, readErr)
	}
	return code, output.String()
}

// version prints the same facts, reads no configuration and takes no options.
func TestVersionCommand(t *testing.T) {
	// Serial: replaces process-wide os.Stdout.
	code, out := capture(t, &os.Stdout, func() int {
		return Main([]string{"version"})
	})
	if code != 0 || out != admin.VersionText() || !strings.Contains(out, "\nmodule jwt identity ") {
		t.Fatalf("version: exit %d, output %q", code, out)
	}
	if code := Main([]string{"version", "--config", "x"}); code != exitFailed {
		t.Fatalf("version with an option: exit %d", code)
	}
}

func TestMainWithCustomModules(t *testing.T) {
	// Serial: replaces process-wide os.Stdout and os.Stderr.
	reg, err := module.NewRegistry(probe{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	document := `{"schema_version":4,"profile":"core","upstreams":[{"id":"u","dial":"127.0.0.1:1"}],` +
		`"apis":[{"id":"a","upstream":"u"}],` +
		`"operations":[{"id":"x","api":"a","method":"GET","target":"/x","access":"allow","auth":"none","cli_probe":{"max_items":2}}]}`
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := capture(t, &os.Stdout, func() int {
		return MainWith([]string{"version"}, reg)
	})
	if code != 0 || !strings.Contains(out, "module cli_probe validate") {
		t.Fatalf("version with modules: exit %d, output %q", code, out)
	}
	code, stderr := capture(t, &os.Stderr, func() int {
		return MainWith([]string{"policy", "validate", "--policy", path}, reg)
	})
	if code != 0 {
		t.Fatalf("validate with modules: exit %d, stderr %q", code, stderr)
	}
	code, stderr = capture(t, &os.Stderr, func() int {
		return Main([]string{"policy", "validate", "--policy", path})
	})
	if code != exitFailed || !strings.Contains(stderr, "UNKNOWN_FIELD") {
		t.Fatalf("validate with the default modules: exit %d, stderr %q", code, stderr)
	}
}

func TestWithModulesSnapshot(t *testing.T) {
	t.Parallel()
	reg, err := module.NewRegistry(probe{})
	if err != nil {
		t.Fatal(err)
	}
	settings := Settings{native: &nativeConfig{}}
	isolated := settings.WithModules(reg)
	other, err := module.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	*reg = *other
	for _, tc := range []struct {
		name     string
		registry *module.Registry
	}{
		{"settings", isolated.native.modules},
		{"controller", isolated.native.controller.Modules},
	} {
		found := false
		for _, info := range tc.registry.Registered() {
			found = found || info.ID == "cli_probe"
		}
		if !found {
			t.Errorf("%s modules changed with the caller registry", tc.name)
		}
	}
}

func TestRunRefusalDiagnostics(t *testing.T) {
	// Serial: replaces process-wide os.Stderr.
	dir := t.TempDir()
	write := func(name string, change func(map[string]any)) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, configDocument(t, dir, change), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	unknown := write("unknown.json", func(s map[string]any) {
		gatewaytest.Section(s, "data")["website"] = true
	})
	shared := write("shared.json", func(s map[string]any) {
		gatewaytest.Section(s, "data")["listen"] = "127.0.0.1:9440"
	})
	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"unknown field", unknown, `unknown field "website"`},
		{"shared listeners", shared, "data.listen and gateway.admin_listen must not share an address and port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stderr := capture(t, &os.Stderr, func() int {
				return Main([]string{"run", "--config", tc.path})
			})
			if code != exitFailed {
				t.Fatalf("run exited %d, stderr %q", code, stderr)
			}
			first := stderr
			if end := strings.IndexByte(stderr, '\n'); end >= 0 {
				first = stderr[:end]
			}
			var event struct {
				Message string `json:"msg"`
				Error   string `json:"error"`
			}
			if err := json.Unmarshal([]byte(first), &event); err != nil {
				t.Fatalf("diagnostic is not JSON: %v (%q)", err, stderr)
			}
			if event.Message != "configuration refused" || event.Error != tc.want {
				t.Fatalf("diagnostic %q / %q, want configuration refused / %q", event.Message, event.Error, tc.want)
			}
		})
	}
}
