// YAML input: same result as JSON, refused constructs, limits and core-schema scalars.

package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestImportYAML(t *testing.T) {
	t.Run("same result as JSON", func(t *testing.T) {
		for _, name := range []string{"orders", "refusals"} {
			fromJSON, jsonReport, err := Import(fixture(t, name+".json"), JSON, testOptions())
			if err != nil {
				t.Fatal(err)
			}
			fromYAML, yamlReport, err := Import(fixture(t, name+".yaml"), YAML, testOptions())
			if err != nil {
				t.Fatal(err)
			}
			if jsonReport.SourceFormat != "json" || yamlReport.SourceFormat != "yaml" {
				t.Fatalf("%s: source formats %q and %q", name, jsonReport.SourceFormat, yamlReport.SourceFormat)
			}
			yamlReport.SourceFormat = jsonReport.SourceFormat
			for _, pair := range [][2]any{{fromJSON, fromYAML}, {jsonReport, yamlReport}} {
				a, err := json.Marshal(pair[0])
				if err != nil {
					t.Fatalf("%s: marshal JSON value: %v", name, err)
				}
				b, err := json.Marshal(pair[1])
				if err != nil {
					t.Fatalf("%s: marshal YAML value: %v", name, err)
				}
				if !bytes.Equal(a, b) {
					t.Fatalf("%s: JSON and YAML differ:\n%s\n%s", name, a, b)
				}
			}
		}
	})

	t.Run("refused constructs", func(t *testing.T) {
		cases := []struct {
			name  string
			spec  string
			kind  yamlKind
			line  int
			limit int
			value string
		}{
			{
				name: "anchor and alias",
				spec: "a: &x 1\nb: *x\n",
				kind: yamlAnchors,
				line: 1,
			},
			{
				name: "merge key",
				spec: "base: 1\nm:\n  <<: {p: 2}\n",
				kind: yamlMergeKey,
				line: 3,
			},
			{
				name: "custom tag",
				spec: "a: 1\nb: !custom 1\n",
				kind: yamlTags,
				line: 2,
			},
			{
				name: "standard tag",
				spec: "b: !!str 2\n",
				kind: yamlTags,
				line: 1,
			},
			{
				name: "second document",
				spec: "a: 1\n---\nb: 2\n",
				kind: yamlDocuments,
				line: 3,
			},
			{
				name:  "duplicate key",
				spec:  "a: 1\na: 2\n",
				kind:  yamlDuplicate,
				line:  2,
				value: "a",
			},
			{
				name: "integer key",
				spec: "paths: {}\n200: x\n",
				kind: yamlKeyType,
				line: 2,
			},
			{
				name: "boolean key",
				spec: "true: y\n",
				kind: yamlKeyType,
				line: 1,
			},
			{
				name: "sequence key",
				spec: "? [1]\n: z\n",
				kind: yamlKeyType,
				line: 1,
			},
			{
				name:  "not a number",
				spec:  "a: 1\nb: .nan\n",
				kind:  yamlNonJSON,
				line:  2,
				value: ".nan",
			},
			{
				name:  "infinity",
				spec:  "b: -.Inf\n",
				kind:  yamlNonJSON,
				line:  1,
				value: "-.Inf",
			},
			{
				name:  "too deep",
				spec:  "a: " + strings.Repeat("[", policy.MaxJSONDepth) + strings.Repeat("]", policy.MaxJSONDepth) + "\n",
				kind:  yamlDepth,
				line:  1,
				limit: policy.MaxJSONDepth,
			},
			{
				name:  "long float",
				spec:  "a: ." + strings.Repeat("7", policy.MaxNumberLength) + "\n",
				kind:  yamlNumberLength,
				line:  1,
				limit: policy.MaxNumberLength,
			},
			{
				name:  "long octal",
				spec:  "a: 0o" + strings.Repeat("7", policy.MaxNumberLength+4) + "\n",
				kind:  yamlNumberLength,
				line:  1,
				limit: policy.MaxNumberLength,
			},
			{
				name: "malformed",
				spec: "a: [1\n",
				kind: yamlMalformed,
			},
			{
				name: "empty",
				spec: "",
				kind: yamlEmpty,
			},
		}
		for _, c := range cases {
			_, err := decode([]byte(c.spec), YAML)
			if yamlErr, ok := errors.AsType[*yamlError](err); !ok || yamlErr.kind != c.kind || yamlErr.line != c.line || yamlErr.limit != c.limit || yamlErr.value != c.value {
				t.Errorf("%s: error %v, want kind %d, line %d, limit %d, value %q", c.name, err, c.kind, c.line, c.limit, c.value)
			}
		}
	})

	t.Run("size limit", func(t *testing.T) {
		big := "# " + strings.Repeat("x", MaxSpecBytes) + "\nopenapi: 3.1.0\n"
		_, _, err := Import([]byte(big), YAML, testOptions())
		if !errors.Is(err, errSpecSize) {
			t.Fatalf("error %v", err)
		}
	})

	t.Run("core schema scalars", func(t *testing.T) {
		spec := "a: yes\nb: 0777\nc: 0o17\nd: 0x1F\ne: 1.50\nf: +3\ng: ~\nh: Null\ni: TRUE\nj: 1_000\nk: .5\nl: '3'\nm: \"null\"\nn: 1e3\no: -0\np:\nq: |\n  text\n" +
			"r: .50\ns: 5.00\nt: +1.50\nu: 5.\n"
		got, err := decode([]byte(spec), YAML)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"a": "yes", "b": json.Number("777"), "c": json.Number("15"), "d": json.Number("31"),
			"e": json.Number("1.50"), "f": json.Number("3"), "g": nil, "h": nil, "i": true,
			"j": "1_000", "k": json.Number("0.5"), "l": "3", "m": "null", "n": json.Number("1e3"),
			"o": json.Number("-0"), "p": nil, "q": "text\n",
			"r": json.Number("0.50"), "s": json.Number("5.00"), "t": json.Number("1.50"), "u": json.Number("5.0"),
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v", got)
		}
	})

	t.Run("document markers", func(t *testing.T) {
		got, err := decode([]byte("---\na: 1\n...\n"), YAML)
		if err != nil || !reflect.DeepEqual(got, map[string]any{"a": json.Number("1")}) {
			t.Fatalf("got %#v, %v", got, err)
		}
	})
}

func TestImportYAMLNumberLength(t *testing.T) {
	for _, c := range []struct{ name, literal, want string }{
		{"padded decimal", strings.Repeat("0", policy.MaxNumberLength) + "1", "1"},
		{"padded negative", "-" + strings.Repeat("0", policy.MaxNumberLength) + "1", "-1"},
		{"padded fraction", strings.Repeat("0", policy.MaxNumberLength) + "1.50", "1.50"},
		{"octal", "0o" + strings.Repeat("7", 31), "9903520314283042199192993791"},
		{"hexadecimal at limit", "0x" + strings.Repeat("f", 26), "20282409603651670423947251286015"},
		{"hexadecimal over limit", "0x" + strings.Repeat("f", 27), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := []byte("openapi: 3.1.0\ninfo:\n  version: " + c.literal + "\npaths: {}\n")
			_, report, err := Import(spec, YAML, testOptions())
			if c.want == "" {
				if yamlErr, ok := errors.AsType[*yamlError](err); !ok || yamlErr.kind != yamlNumberLength || yamlErr.line != 3 || yamlErr.limit != policy.MaxNumberLength {
					t.Fatalf("oversized decimal conversion should be refused on its YAML line: %v", err)
				}
				return
			}
			if err != nil || report.DescriptionVersion != c.want {
				t.Fatalf("number within the JSON limit should import as %s: report %+v, error %v", c.want, report, err)
			}
		})
	}
}

// The command prints what is wrong and on which line for every YAML refusal.
func TestYAMLRefusalText(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, spec, want string }{
		{"empty", "", "the description is empty"},
		{"malformed", "a: [1\n", "not valid YAML: "},
		{"documents", "a: 1\n---\nb: 2\n", "line 3: more than one document"},
		{"anchor", "a: 1\nb: &x 2\n", "line 2: anchors and aliases are not supported"},
		{"tag", "a: 1\nb: !!str 2\n", "line 2: tags are not supported"},
		{"depth", "a: 1\nb: " + strings.Repeat("[", policy.MaxJSONDepth) + strings.Repeat("]", policy.MaxJSONDepth) + "\n", fmt.Sprintf("line 2: nested deeper than %d", policy.MaxJSONDepth)},
		{"duplicate", "a: 1\nb: 2\na: 3\n", `line 3: duplicate key "a"`},
		{"key type", "a: 1\n2: y\n", "line 2: key is not a string"},
		{"merge key", "a: 1\n<<: {b: 1}\n", "line 2: merge keys are not supported"},
		{"not JSON", "a: 1\nb: .nan\n", "line 2: .nan is not representable in JSON"},
		{"long number", "a: 1\nb: ." + strings.Repeat("7", policy.MaxNumberLength) + "\n", fmt.Sprintf("line 2: number longer than %d characters", policy.MaxNumberLength)},
	} {
		var stderr bytes.Buffer
		code := Command(newRun(t, "spec.yaml", []byte(c.spec)).args(), &stderr, testLimits)
		if code != ExitFailed || !strings.Contains(stderr.String(), c.want) {
			t.Errorf("%s: exit %d, %q; want %q", c.name, code, stderr.String(), c.want)
		}
	}
}

// A result over a capacity limit tells the operator which limits applied and
// how to check against the deployment's own.
func TestLimitRefusalText(t *testing.T) {
	t.Parallel()
	spec := "openapi: 3.1.0\npaths:\n"
	for n := range policy.DefaultOperations + 1 {
		spec += fmt.Sprintf("  /p%d: {get: {operationId: p%d}}\n", n, n)
	}
	var stderr bytes.Buffer
	code := Command(newRun(t, "spec.yaml", []byte(spec)).args(), &stderr, testLimits)
	if code != ExitFailed || !strings.Contains(stderr.String(), fmt.Sprintf("%d operations", policy.DefaultOperations)) || !strings.Contains(stderr.String(), "--config") {
		t.Errorf("exit %d, %q; want the operation limit and --config", code, stderr.String())
	}
}
