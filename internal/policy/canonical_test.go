// Canonical golden cases: TestCanonicalCases checks Canonical against the
// cases in dashboard/e2e/canonical-cases.json that the Dashboard's
// canonical.spec.ts also checks. Regenerate the canonical members:
// APIWARD_UPDATE_CANONICAL=1 go test ./internal/policy

package policy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCanonicalCases(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "dashboard", "e2e", "canonical-cases.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading canonical-cases.json: %v", err)
	}
	var golden struct {
		About string `json:"about"`
		Cases []struct {
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			Canonical json.RawMessage `json:"canonical"`
		} `json:"cases"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&golden); err != nil {
		t.Fatalf("decoding canonical-cases.json: %v", err)
	}
	if len(golden.Cases) == 0 {
		t.Fatal("canonical-cases.json holds no cases")
	}
	update := os.Getenv("APIWARD_UPDATE_CANONICAL") == "1"
	for i := range golden.Cases {
		entry := &golden.Cases[i]
		var input Policy
		if err := json.Unmarshal(entry.Input, &input); err != nil {
			t.Fatalf("%s: decoding the input policy: %v", entry.Name, err)
		}
		output, err := Canonical(input)
		if err != nil {
			t.Fatalf("%s: Canonical: %v", entry.Name, err)
		}
		encoded, err := json.Marshal(output)
		if err != nil {
			t.Fatalf("%s: encoding the canonical form: %v", entry.Name, err)
		}
		if update {
			entry.Canonical = encoded
			continue
		}
		recorded := bytes.TrimSpace(entry.Canonical)
		if len(recorded) == 0 || string(recorded) == "null" {
			t.Errorf("%s: no canonical form recorded; regenerate: APIWARD_UPDATE_CANONICAL=1 go test ./internal/policy", entry.Name)
			continue
		}
		var got, want any
		if err := json.Unmarshal(encoded, &got); err != nil {
			t.Fatalf("%s: decoding the computed canonical form: %v", entry.Name, err)
		}
		if err := json.Unmarshal(entry.Canonical, &want); err != nil {
			t.Fatalf("%s: decoding the recorded canonical form: %v", entry.Name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: canonical form differs; regenerate: APIWARD_UPDATE_CANONICAL=1 go test ./internal/policy", entry.Name)
		}
	}
	if update {
		document, err := json.MarshalIndent(golden, "", "  ")
		if err != nil {
			t.Fatalf("encoding canonical-cases.json: %v", err)
		}
		if err := os.WriteFile(path, append(document, '\n'), 0o644); err != nil {
			t.Fatalf("writing canonical-cases.json: %v", err)
		}
		return
	}
}
