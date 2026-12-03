// The command line's usage lists every option the policy and audit commands
// take, as their own usage does.

package gateway

import (
	"strings"
	"testing"
)

func TestUsageListsEveryCommandOption(t *testing.T) {
	t.Parallel()
	for _, option := range []string{"--with-permits", "--max-body-bytes", "--with-upstream", "oldest first"} {
		if !strings.Contains(nativeUsage, option) {
			t.Errorf("the usage does not mention %q", option)
		}
	}
}
