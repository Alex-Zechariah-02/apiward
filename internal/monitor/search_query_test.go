// Security-log query parsing: a repeated filter is refused, and the first
// invalid filter is named in a fixed order.

package monitor

import (
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestParseQueryRefusesRepeatedFilters(t *testing.T) {
	for _, name := range []string{"ref", "subject", "operation", "decision", "from", "to"} {
		if _, field := ParseQuery(map[string][]string{name: {"a", "b"}}); field != name {
			t.Errorf("repeated %s: field %q", name, field)
		}
	}
}

func TestParseQueryNamesTheFirstInvalidFilter(t *testing.T) {
	long := strings.Repeat("x", 300)
	for range 50 {
		if _, field := ParseQuery(map[string][]string{"operation": {long}, "ref": {long}, "to": {"soon"}, "from": {"later"}}); field != "ref" {
			t.Fatalf("named %q, want ref", field)
		}
	}
}

func TestParseQueryBounds(t *testing.T) {
	id, subject := strings.Repeat("a", policy.MaxIDLength), strings.Repeat("s", policy.MaxSubjectLength)
	for _, c := range []struct {
		values map[string][]string
		field  string
	}{
		{map[string][]string{}, ""},
		{map[string][]string{"ref": {"a"}}, ""},
		{map[string][]string{"ref": {id}, "operation": {id}, "subject": {subject}}, ""},
		{map[string][]string{"ref": {id + "a"}}, "ref"},
		{map[string][]string{"operation": {id + "a"}}, "operation"},
		{map[string][]string{"subject": {subject + "s"}}, "subject"},
		{map[string][]string{"decision": {"refused"}}, ""},
		{map[string][]string{"decision": {"maybe"}}, "decision"},
		{map[string][]string{"from": {"2026-11-29T00:00:00Z"}}, ""},
		{map[string][]string{"to": {"2026-11-29T00:00:00Z"}}, ""},
		{map[string][]string{"from": {"2026-11-29T00:00:00Z"}, "to": {"2026-11-30T00:00:00Z"}}, ""},
		{map[string][]string{"from": {"2026-11-30T00:00:00Z"}, "to": {"2026-11-29T00:00:00Z"}}, "to"},
	} {
		if _, field := ParseQuery(c.values); field != c.field {
			t.Errorf("%v: field %q, want %q", c.values, field, c.field)
		}
	}
}

func TestParseQueryRefusesZeroTime(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		values map[string][]string
		field  string
	}{
		{map[string][]string{"from": {"0001-01-01T00:00:00Z"}}, "from"},
		{map[string][]string{"to": {"0001-01-01T00:00:00Z"}}, "to"},
		{map[string][]string{"to": {"0000-12-31T23:00:00-01:00"}}, "to"},
		{map[string][]string{"from": {"2026-11-29T00:00:00Z"}, "to": {"0001-01-01T00:00:00Z"}}, "to"},
		{map[string][]string{"to": {"0001-01-01T00:00:00.000000001Z"}}, ""},
	} {
		if _, field := ParseQuery(c.values); field != c.field {
			t.Errorf("%v: field %q, want %q", c.values, field, c.field)
		}
	}
}
