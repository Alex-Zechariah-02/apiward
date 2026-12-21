// Reading a rotated name: Parse's answers over the shared conformance
// cases, without a file system, so the names a platform cannot hold (the
// colon case) are checked on it too.

package securitylog_test

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
	"github.com/Alex-Zechariah-02/apiward/securitylog/securitylogtest"
)

func TestParseReadsEveryName(t *testing.T) {
	t.Parallel()
	for _, tc := range securitylogtest.ParsedNames() {
		f, ok := securitylog.Parse(tc.Name, securitylogtest.Active)
		if ok != tc.Rotated {
			t.Errorf("Parse(%q) read it as rotated: %v, want %v", tc.Name, ok, tc.Rotated)
			continue
		}
		if ok && (f.Name != tc.Name || f.Packed != tc.Packed || f.Number != tc.Number || !f.Rotated.Equal(tc.Time)) {
			t.Errorf("Parse(%q) = {Packed:%v Number:%d Rotated:%s}, want {%v %d %s}",
				tc.Name, f.Packed, f.Number, f.Rotated, tc.Packed, tc.Number, tc.Time)
		}
	}
}
