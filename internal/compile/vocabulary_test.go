// The frame and referrer vocabularies the package exports: every listed
// value is one the policy grammar accepts, and no other value is accepted.

package compile

import "testing"

// Each frame setting Frames lists maps to an X-Frame-Options value and each
// referrer Referrers lists is known; "allow" and "origin" are not in the
// grammar.
func TestFramesAndReferrersAreAccepted(t *testing.T) {
	t.Parallel()
	for _, setting := range Frames() {
		if frameHeader(setting) == "" {
			t.Errorf("frame %q maps to no X-Frame-Options value", setting)
		}
	}
	if got := frameHeader("allow"); got != "" {
		t.Errorf(`frame "allow" maps to %q, want no header value`, got)
	}
	for _, value := range Referrers() {
		if !knownReferrer(value) {
			t.Errorf("referrer %q is not accepted", value)
		}
	}
	if knownReferrer("origin") {
		t.Error(`referrer "origin" is accepted, want refused`)
	}
}
