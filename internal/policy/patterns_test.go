// Identifier grammar: the patterns exported for the Dashboard must accept
// exactly what CheckID and IsSubjectID accept, checked over every byte and
// the length bounds.

package policy

import (
	"regexp"
	"strings"
	"testing"
)

func TestPatternsAcceptWhatTheChecksAccept(t *testing.T) {
	t.Parallel()
	id := regexp.MustCompile(IDPattern())
	subject := regexp.MustCompile(SubjectPattern())
	inputs := []string{""}
	for b := range 256 {
		s := string([]byte{byte(b)})
		inputs = append(inputs, s, "a"+s, s+"a")
	}
	inputs = append(inputs,
		strings.Repeat("a", MaxIDLength),
		strings.Repeat("a", MaxIDLength+1),
		strings.Repeat("a", MaxSubjectLength),
		strings.Repeat("a", MaxSubjectLength+1),
	)
	for _, input := range inputs {
		if id.MatchString(input) != (CheckID(input, "id") == nil) {
			t.Errorf("IDPattern and CheckID differ on %q", input)
		}
		if subject.MatchString(input) != IsSubjectID(input) {
			t.Errorf("SubjectPattern and IsSubjectID differ on %q", input)
		}
	}
}
