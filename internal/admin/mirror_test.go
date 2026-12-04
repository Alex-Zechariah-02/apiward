// Dashboard bounds: the Dashboard checks some inputs before it sends them,
// with copies of the gateway's limits. These tests read each copy from the
// Dashboard source and fail when it no longer equals the gateway's constant,
// so a changed limit cannot leave the browser refusing or allowing a
// different range than the Admin API.

package admin

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func dashboardSource(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "dashboard", "src", filepath.FromSlash(path)))
	if err != nil {
		t.Fatalf("reading the Dashboard source: %v", err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// dashboardNumber reads the first number that pattern's group captures in a
// Dashboard source file; underscores are digit separators.
func dashboardNumber(t *testing.T, path, pattern string) int64 {
	t.Helper()
	found := regexp.MustCompile(pattern).FindStringSubmatch(dashboardSource(t, path))
	if found == nil {
		t.Fatalf("%s: nothing matches %s", path, pattern)
	}
	value, err := strconv.ParseInt(strings.ReplaceAll(found[1], "_", ""), 10, 64)
	if err != nil {
		t.Fatalf("%s: %q is not a number: %v", path, found[1], err)
	}
	return value
}

func constant(name string) string {
	return `(?m)^(?:export )?const ` + name + ` = ([0-9_]+)$`
}

func TestDashboardBoundsMatchTheGateway(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		path, pattern string
		want          int64
	}{
		{"deploy/draft-detail.tsx", constant("maxTrialSeconds"), controller.MaxConfirmSeconds},
		{"deploy/rule-steps.tsx", constant("minRuleSeconds"), store.MinOverrideSeconds},
		{"deploy/rule-steps.tsx", constant("maxRuleSeconds"), store.MaxOverrideSeconds},
		{"deploy/rule-steps.tsx", constant("maxRuleCount"), compile.MaxRateCount},
		{"access/blocking.tsx", constant("maxSubjectChars"), policy.MaxSubjectLength},
		{"access/block-action.ts", constant("maxReasonChars"), store.MaxReason},
		{"policy/designer/inputs.ts", `id\.length > ([0-9]+)`, policy.MaxIDLength},
	} {
		if got := dashboardNumber(t, c.path, c.pattern); got != c.want {
			t.Errorf("%s %s = %d, the gateway's limit is %d", c.path, c.pattern, got, c.want)
		}
	}
	if count := dashboardNumber(t, "deploy/rule-steps.tsx", constant("minRuleCount")); !compile.RateCountValid(count) || compile.RateCountValid(count-1) {
		t.Errorf("minRuleCount = %d is not the gateway's smallest rate count", count)
	}
}

func TestDashboardMethodsMatchThePolicy(t *testing.T) {
	t.Parallel()
	list := regexp.MustCompile(`export const methods = \[([^\]]*)\]`).FindStringSubmatch(dashboardSource(t, "policy/designer/model.ts"))
	if list == nil {
		t.Fatal("policy/designer/model.ts: no methods list")
	}
	var offered []string
	for _, quoted := range regexp.MustCompile(`'([A-Z]+)'`).FindAllStringSubmatch(list[1], -1) {
		offered = append(offered, quoted[1])
	}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace} {
		if slices.Contains(offered, method) != policy.IsMethod(method) {
			t.Errorf("%s: the Dashboard offers it %t, the policy accepts it %t", method, slices.Contains(offered, method), policy.IsMethod(method))
		}
	}
}
