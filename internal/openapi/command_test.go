// Command line: flags, exit codes, never-overwrite and limits.

package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/module"
)

type commandRun struct {
	dir, spec, base, out, report string
}

func newRun(t *testing.T, specName string, spec []byte) commandRun {
	t.Helper()
	dir := t.TempDir()
	run := commandRun{
		dir:    dir,
		spec:   filepath.Join(dir, specName),
		base:   filepath.Join(dir, "base.json"),
		out:    filepath.Join(dir, "out.json"),
		report: filepath.Join(dir, "report.json"),
	}
	base, err := json.Marshal(testBase())
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{run.spec: spec, run.base: base} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return run
}

func (r commandRun) args(extra ...string) []string {
	args := []string{"import-openapi", "--spec", r.spec, "--api", "orders", "--upstream", "orders-svc",
		"--base", r.base, "--out", r.out, "--report", r.report}
	return append(args, extra...)
}

// raisedOperations is the operation limit of the "raised" settings file.
const raisedOperations = policy.DefaultOperations + 64

// testLimits reads the settings files the tests name: "raised" raises the
// operation limit; any other is unreadable.
func testLimits(path string) (policy.Limits, error) {
	if path != "raised" {
		return policy.Limits{}, errors.New("no such settings file")
	}
	return policy.Limits{Operations: raisedOperations}, nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

type commandModule struct{}

func (commandModule) Info() module.Info {
	return module.Info{ID: "command_probe", Phase: module.Validate}
}

func (commandModule) Compile(module.Operation, json.RawMessage) (module.Check, error) {
	return nil, nil
}

func modulePolicy(t *testing.T) []byte {
	t.Helper()
	p := testBase()
	p.Operations[1].Modules = map[string]json.RawMessage{"command_probe": json.RawMessage(`{"max_items":2}`)}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestImportCommand(t *testing.T) {
	t.Run("writes policy and report", func(t *testing.T) {
		run := newRun(t, "orders.yaml", fixture(t, "orders.yaml"))
		var stderr bytes.Buffer
		if code := Command(run.args(), &stderr, testLimits); code != ExitPartial {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		document, readErr := os.ReadFile(run.out)
		if _, err := policy.DecodePolicy(document, policy.Limits{}); readErr != nil || err != nil || !bytes.HasSuffix(document, []byte("}\n")) {
			t.Fatalf("policy file: read %v, decode %v", readErr, err)
		}
		raw, readErr := os.ReadFile(run.report)
		var report Report
		if err := json.Unmarshal(raw, &report); readErr != nil || err != nil || report.SourceFormat != "yaml" || len(report.Refused) != 2 {
			t.Fatalf("report: read %v, unmarshal %v %+v", readErr, err, report)
		}
		if !strings.Contains(stderr.String(), "6 of 8 operations") {
			t.Fatalf("summary: %q", stderr.String())
		}
	})

	t.Run("everything mapped exits 0", func(t *testing.T) {
		spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/orders":{"get":{"operationId":"list","security":[{"b":[]}]}}},"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}}}`
		run := newRun(t, "spec.JSON", []byte(spec))
		if code := Command(run.args("--max-body-bytes", fmt.Sprintf("%d", policy.MaxBodyLimit)), new(bytes.Buffer), testLimits); code != ExitComplete {
			t.Fatalf("exit %d", code)
		}
	})

	t.Run("nothing written", func(t *testing.T) {
		big := append([]byte(`{"openapi":"3.1.0","x":"`), bytes.Repeat([]byte("x"), MaxSpecBytes)...)
		big = append(big, `"}`...)
		cases := []struct {
			name, specName string
			spec           []byte
			args           func(commandRun) []string
			want           string
		}{
			{"no subcommand", "s.json", nil, func(r commandRun) []string { return nil }, "usage"},
			{"unknown subcommand", "s.json", nil, func(r commandRun) []string { return []string{"export"} }, "usage"},
			{"missing flag", "s.json", nil, func(r commandRun) []string { return r.args()[:11] }, "--report is required"},
			{"repeated flag", "s.json", nil, func(r commandRun) []string { return r.args("--api", "other") }, "more than once"},
			{"extra argument", "s.json", nil, func(r commandRun) []string { return r.args("extra") }, "usage"},
			{"unknown flag", "s.json", nil, func(r commandRun) []string { return r.args("--dial", "x") }, "usage"},
			{"file type", "s.txt", nil, func(r commandRun) []string { return r.args() }, "unsupported file type"},
			{"spec too large", "s.json", big, func(r commandRun) []string { return r.args() }, "1 MiB"},
			{"missing spec", "s.json", nil, func(r commandRun) []string { a := r.args(); a[2] = filepath.Join(r.dir, "gone.json"); return a }, "spec"},
			{"spec is a directory", "s.json", nil, func(r commandRun) []string {
				dir := filepath.Join(r.dir, "specdir.json")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				a := r.args()
				a[2] = dir
				return a
			}, "regular file"},
			{"body limit zero", "s.json", nil, func(r commandRun) []string { return r.args("--max-body-bytes", "0") }, "max-body-bytes"},
			{"body limit text", "s.json", nil, func(r commandRun) []string { return r.args("--max-body-bytes", "lots") }, "max-body-bytes"},
			{"body limit high", "s.json", nil, func(r commandRun) []string {
				return r.args("--max-body-bytes", fmt.Sprintf("%d", policy.MaxBodyLimit+1))
			}, "max-body-bytes"},
			{"bad base", "s.json", nil, func(r commandRun) []string {
				if err := os.WriteFile(r.base, []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
				return r.args()
			}, "base"},
			{"bad spec", "s.json", []byte("{"), func(r commandRun) []string { return r.args() }, "malformed_json"},
			{"report is the output", "s.json", nil, func(r commandRun) []string { a := r.args(); a[12] = r.out; return a }, "different files"},
		}
		for _, c := range cases {
			spec := c.spec
			if spec == nil {
				spec = fixture(t, "orders.json")
			}
			run := newRun(t, c.specName, spec)
			var stderr bytes.Buffer
			code := Command(c.args(run), &stderr, testLimits)
			if code != ExitFailed || !strings.Contains(stderr.String(), c.want) {
				t.Errorf("%s: exit %d, stderr %q, want %q", c.name, code, stderr.String(), c.want)
			}
			if exists(run.out) || exists(run.report) {
				t.Errorf("%s: a file was written", c.name)
			}
		}
	})

	t.Run("never overwrites", func(t *testing.T) {
		for _, target := range []string{"out", "report"} {
			run := newRun(t, "orders.json", fixture(t, "orders.json"))
			existing, other := run.out, run.report
			if target == "report" {
				existing, other = run.report, run.out
			}
			if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			if code := Command(run.args(), &stderr, testLimits); code != ExitFailed || !strings.Contains(stderr.String(), "already exists") {
				t.Fatalf("%s: exit %d, %q", target, code, stderr.String())
			}
			if kept, err := os.ReadFile(existing); err != nil || string(kept) != "keep" || exists(other) {
				t.Fatalf("%s: read %v, existing file changed or the other file was written", target, err)
			}
		}
	})

	t.Run("compile failure writes nothing", func(t *testing.T) {
		run := newRun(t, "orders.json", fixture(t, "orders.json"))
		full := testBase()
		full.Operations, full.Permits = nil, nil
		for i := range policy.DefaultOperations - 1 {
			full.Operations = append(full.Operations, policy.Operation{ID: fmt.Sprintf("inventory.op%d", i),
				API: "inventory", Method: "GET", Target: fmt.Sprintf("/inventory/%d", i), Access: "allow", Auth: "required"})
		}
		base, marshalErr := json.Marshal(full)
		writeErr := os.WriteFile(run.base, base, 0o600)
		var stderr bytes.Buffer
		if code := Command(run.args(), &stderr, testLimits); marshalErr != nil || writeErr != nil || code != ExitFailed || !strings.Contains(stderr.String(), "LIMIT_EXCEEDED") {
			t.Fatalf("marshal %v, write %v, exit %d, %q", marshalErr, writeErr, code, stderr.String())
		}
		if exists(run.out) || exists(run.report) {
			t.Fatal("a file was written")
		}
		// The deployment's raised limit, read with --config, admits it and
		// is recorded in the report.
		if code := Command(run.args("--config", "raised"), &stderr, testLimits); code == ExitFailed {
			t.Fatalf("with the deployment's limits: %q", stderr.String())
		}
		var written Report
		if raw, err := os.ReadFile(run.report); err != nil || json.Unmarshal(raw, &written) != nil || written.Limits.Operations != raisedOperations {
			t.Fatalf("report limits %+v, %v", written.Limits, err)
		}
	})
}

func TestPolicyCommandsWithModules(t *testing.T) {
	reg, err := module.NewRegistry(commandModule{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, modulePolicy(t), 0o600); err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(dir, "spec.json")
	spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/orders":{"get":{"operationId":"list","security":[{"b":[]}]}}},"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}}}`
	if err := os.WriteFile(specPath, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args func(string) []string
	}{
		{"validate", func(string) []string {
			return []string{"validate", "--policy", policyPath}
		}},
		{"export-openapi", func(prefix string) []string {
			return []string{"export-openapi", "--policy", policyPath, "--api", "orders", "--out", prefix + ".json", "--report", prefix + ".report.json"}
		}},
		{"import-openapi", func(prefix string) []string {
			return []string{"import-openapi", "--spec", specPath, "--api", "orders", "--upstream", "orders-svc", "--base", policyPath, "--out", prefix + ".json", "--report", prefix + ".report.json"}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var plainErr bytes.Buffer
			if code := Command(c.args(filepath.Join(dir, c.name+"-plain")), &plainErr, testLimits); code != ExitFailed || !strings.Contains(plainErr.String(), "UNKNOWN_FIELD") {
				t.Fatalf("default command: exit %d, %q", code, plainErr.String())
			}
			var withErr bytes.Buffer
			if code := CommandWith(c.args(filepath.Join(dir, c.name+"-with")), &withErr, testLimits, reg); code != ExitComplete {
				t.Fatalf("command with modules: exit %d, %q", code, withErr.String())
			}
		})
	}

	t.Run("export reports module settings", func(t *testing.T) {
		out := filepath.Join(dir, "inventory.json")
		reportPath := filepath.Join(dir, "inventory.report.json")
		var stderr bytes.Buffer
		args := []string{"export-openapi", "--policy", policyPath, "--api", "inventory", "--out", out, "--report", reportPath}
		if code := CommandWith(args, &stderr, testLimits, reg); code != ExitPartial {
			t.Fatalf("exit %d, %q", code, stderr.String())
		}
		raw, err := os.ReadFile(reportPath)
		if err != nil {
			t.Fatal(err)
		}
		var report ExportReport
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, changed := range report.Changed {
			if changed.Operation == "inventory.list" && changed.Field == "modules" && strings.Contains(changed.Note, "command_probe") {
				found = true
			}
		}
		if !found {
			t.Fatalf("changed %+v", report.Changed)
		}
	})
}
