// YAML input: same result as JSON, refused constructs, limits and core-schema scalars.

package openapi

import (
	"bytes"
	"encoding/json"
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
		cases := []struct{ name, spec, want string }{
			{"anchor and alias", "a: &x 1\nb: *x\n", "line 1: anchors"},
			{"merge key", "base: 1\nm:\n  <<: {p: 2}\n", "line 3: merge keys"},
			{"custom tag", "a: 1\nb: !custom 1\n", "line 2: tags"},
			{"standard tag", "b: !!str 2\n", "line 1: tags"},
			{"second document", "a: 1\n---\nb: 2\n", "line 3: more than one document"},
			{"duplicate key", "a: 1\na: 2\n", "line 2: duplicate key"},
			{"integer key", "paths: {}\n200: x\n", "line 2: key is not a string"},
			{"boolean key", "true: y\n", "line 1: key is not a string"},
			{"sequence key", "? [1]\n: z\n", "line 1: key is not a string"},
			{"not a number", "a: 1\nb: .nan\n", "line 2: .nan is not representable in JSON"},
			{"infinity", "b: -.Inf\n", "line 1: -.Inf is not representable in JSON"},
			{"too deep", "a: " + strings.Repeat("[", policy.MaxJSONDepth) + strings.Repeat("]", policy.MaxJSONDepth) + "\n", fmt.Sprintf("line 1: nested deeper than %d", policy.MaxJSONDepth)},
			{"long float", "a: ." + strings.Repeat("7", policy.MaxNumberLength) + "\n", fmt.Sprintf("line 1: number longer than %d characters", policy.MaxNumberLength)},
			{"long octal", "a: 0o" + strings.Repeat("7", policy.MaxNumberLength+4) + "\n", fmt.Sprintf("line 1: number longer than %d characters", policy.MaxNumberLength)},
			{"malformed", "a: [1\n", "not valid YAML"},
			{"empty", "", "empty"},
		}
		for _, c := range cases {
			_, err := decode([]byte(c.spec), YAML)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: error %v, want %q", c.name, err, c.want)
			}
		}
	})

	t.Run("size limit", func(t *testing.T) {
		big := "# " + strings.Repeat("x", MaxSpecBytes) + "\nopenapi: 3.1.0\n"
		_, _, err := Import([]byte(big), YAML, testOptions())
		if err == nil || !strings.Contains(err.Error(), "1 MiB") {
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
				if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("line 3: number longer than %d characters", policy.MaxNumberLength)) {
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
