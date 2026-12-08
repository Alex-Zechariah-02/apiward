// Export command tests: written files, round trip, exit codes and refused command lines.

package openapi

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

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
