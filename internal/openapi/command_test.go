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
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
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
			{"bad base", "s.json", nil, func(r commandRun) []string { os.WriteFile(r.base, []byte("{}"), 0o600); return r.args() }, "base"},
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

func TestExportCommand(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(source, fixture(t, "policy-shop.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := func(out, report string, extra ...string) []string {
		return append([]string{"export-openapi", "--policy", source, "--api", "shop", "--out", out, "--report", report}, extra...)
	}
	t.Run("writes both files and round trips", func(t *testing.T) {
		out, report := filepath.Join(dir, "shop.yaml"), filepath.Join(dir, "shop.report.json")
		var stderr bytes.Buffer
		if code := Command(args(out, report), &stderr, testLimits); code != ExitPartial || !strings.Contains(stderr.String(), "exported 8 of 8 operations (3 changed)") {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		raw, err := os.ReadFile(report)
		if err != nil {
			t.Fatal(err)
		}
		var written ExportReport
		if err := json.Unmarshal(raw, &written); err != nil || len(written.Changed) != 3 {
			t.Fatalf("report %v %s", err, raw)
		}
		imported, importReport := filepath.Join(dir, "back.json"), filepath.Join(dir, "back.report.json")
		code := Command([]string{"import-openapi", "--spec", out, "--api", "shop", "--upstream", "shop-svc", "--base", source,
			"--with-permits", "--out", imported, "--report", importReport}, &stderr, testLimits)
		back, err := os.ReadFile(imported)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := policy.DecodePolicy(back, policy.Limits{})
		if code != ExitComplete || err != nil {
			t.Fatalf("import exit %d, %v: %s", code, err, stderr.String())
		}
		got, err := policy.Encode(decoded)
		if err != nil {
			t.Fatal(err)
		}
		want, err := policy.Encode(policyFixture(t, "policy-shop.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("command round trip differs:\n%s", got)
		}
	})
	t.Run("everything exact exits 0", func(t *testing.T) {
		exact := policyFixture(t, "policy-public.json")
		exact.Operations = slices.DeleteFunc(exact.Operations, func(op policy.Operation) bool { return op.ID == "site.pages" })
		data, marshalErr := json.Marshal(exact)
		path := filepath.Join(dir, "exact.json")
		writeErr := os.WriteFile(path, data, 0o600)
		code := Command([]string{"export-openapi", "--policy", path, "--api", "site", "--out", filepath.Join(dir, "site.json"),
			"--report", filepath.Join(dir, "site.report.json"), "--with-upstream"}, new(bytes.Buffer), testLimits)
		if marshalErr != nil || writeErr != nil || code != ExitComplete {
			t.Fatalf("marshal %v, write %v, exit %d", marshalErr, writeErr, code)
		}
	})
	t.Run("nothing written", func(t *testing.T) {
		writeErr := os.WriteFile(filepath.Join(dir, "taken.json"), []byte("keep"), 0o600)
		cases := []struct {
			name string
			args []string
			want string
		}{
			{"unknown api", []string{"export-openapi", "--policy", source, "--api", "nope"}, "not in the policy"},
			{"trust flag", []string{"--with-trust"}, "usage"},
			{"blocked flag", []string{"--with-blocked"}, "usage"},
			{"repeated switch", []string{"--with-upstream", "--with-upstream"}, "more than once"},
			{"file type", []string{"out.txt"}, "unsupported file type"},
			{"existing out", []string{"taken"}, "already exists"},
			{"missing policy", []string{"export-openapi", "--api", "shop"}, "--policy is required"},
		}
		for _, c := range cases {
			out, report := filepath.Join(dir, c.name+".json"), filepath.Join(dir, c.name+".report.json")
			full := args(out, report, c.args...)
			switch c.args[0] {
			case "export-openapi":
				full = append(c.args, "--out", out, "--report", report)
			case "out.txt":
				out = filepath.Join(dir, "out.txt")
				full = args(out, report)
			case "taken":
				out = filepath.Join(dir, "taken.json")
				full = args(out, report)
			}
			var stderr bytes.Buffer
			if code := Command(full, &stderr, testLimits); code != ExitFailed || !strings.Contains(stderr.String(), c.want) {
				t.Errorf("%s: exit %d, %q, want %q", c.name, code, stderr.String(), c.want)
			}
			if exists(report) || (c.args[0] != "taken" && exists(out)) {
				t.Errorf("%s: a file was written", c.name)
			}
		}
		if kept, err := os.ReadFile(filepath.Join(dir, "taken.json")); writeErr != nil || err != nil || string(kept) != "keep" {
			t.Fatalf("write %v, read %v, existing file changed", writeErr, err)
		}
	})
}
