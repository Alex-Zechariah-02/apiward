// The command line's usage lists every command and every option the policy
// and audit commands take, and the parser takes each command it lists.

package gateway

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/operator"
)

func TestUsageListsEveryCommandOption(t *testing.T) {
	t.Parallel()
	for _, option := range []string{"--with-permits", "--max-body-bytes", "--with-upstream", "oldest first"} {
		if !strings.Contains(nativeUsage(), option) {
			t.Errorf("the usage does not mention %q", option)
		}
	}
}

func TestUsageListsEveryGatewayCommand(t *testing.T) {
	t.Parallel()
	want := []string{
		"usage: apiward run --config <file>",
		"  apiward version",
		"  apiward health --config <file>",
		"  apiward jwks --config <file>",
		"  apiward install --config <file> --admin <name>",
		"  apiward enrol --config <file> --admin <name> --permissions <list>",
		"  apiward disable --config <file> --admin <name>",
		"  apiward migrate --config <file>",
		"  apiward backup --config <file> --output <file>",
		"  apiward restore --config <file> --backup <file>",
		"  apiward recover-clock --config <file>",
	}
	lines := strings.Split(nativeUsage(), "\n")
	if len(lines) < len(want) || !slices.Equal(lines[:len(want)], want) {
		t.Fatalf("usage:\n%s\nwant it to begin:\n%s", nativeUsage(), strings.Join(want, "\n"))
	}
}

func TestParserTakesEveryOperatorCommand(t *testing.T) {
	// Serial: replaces process-wide os.Stderr.
	missing := t.TempDir() + "/missing.json"
	for _, c := range operator.Commands() {
		args := []string{c.Name, "--config", missing}
		for _, option := range c.Options {
			args = append(args, "--"+option.Name, "value")
		}
		code, output := capture(t, &os.Stderr, func() int { return Main(args) })
		// The command line was read: only its configuration file is refused.
		if code != exitFailed || !strings.Contains(output, `"msg":"command refused"`) {
			t.Errorf("%v: exit %d, %s", args, code, output)
		}
	}
}
