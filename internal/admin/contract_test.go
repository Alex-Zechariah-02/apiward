// Dashboard contract tests: contractText renders the Dashboard's shared
// contract module from the gateway's Go definitions. TestDashboardContract
// fails when the committed module differs, or rewrites it when
// APIWARD_UPDATE_CONTRACT is 1; TestContractPatterns compiles the rendered
// patterns and round-trips the ETag form policyETag writes.

package admin

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// contractQuote writes one string the way the module quotes it: single
// quotes, a doubled backslash and an escaped quote.
func contractQuote(text string) string {
	text = strings.ReplaceAll(text, `\`, `\\`)
	text = strings.ReplaceAll(text, `'`, `\'`)
	return "'" + text + "'"
}

// contractString reads one exported string back out of the rendered module,
// undoing the module's quoting.
func contractString(t *testing.T, text, name string) string {
	t.Helper()
	found := regexp.MustCompile(`export const ` + name + ` = '((?:[^'\\]|\\.)*)'`).FindStringSubmatch(text)
	if found == nil {
		t.Fatalf("the rendered module has no exported %s", name)
	}
	var b strings.Builder
	rest := found[1]
	for len(rest) > 0 {
		if rest[0] == '\\' {
			b.WriteByte(rest[1])
			rest = rest[2:]
			continue
		}
		b.WriteByte(rest[0])
		rest = rest[1:]
	}
	return b.String()
}

// contractList writes an exported const list of already-rendered items and,
// when kind is not empty, its union type.
func contractList(b *strings.Builder, name, kind string, items []string) {
	b.WriteString("export const " + name + " = [" + strings.Join(items, ", ") + "] as const\n")
	if kind != "" {
		b.WriteString("export type " + kind + " = (typeof " + name + ")[number]\n")
	}
}

// contractText renders the Dashboard's Admin API contract module: the header,
// the string lists, the number lists, the numbers and the strings, in the
// order the render table lists them.
func contractText(t *testing.T) string {
	t.Helper()
	methods := []string{}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace} {
		if policy.IsMethod(method) {
			methods = append(methods, method)
		}
	}
	minRuleCount := int64(0)
	for !compile.RateCountValid(minRuleCount) {
		minRuleCount++
	}
	var b strings.Builder
	b.WriteString("// The Admin API contract the Dashboard shares with the gateway: codes, kinds,\n" +
		"// states, permissions, limits and ID forms. TestDashboardContract in\n" +
		"// internal/admin generates it from the gateway's Go definitions and fails when\n" +
		"// it differs. Regenerate: APIWARD_UPDATE_CONTRACT=1 go test ./internal/admin\n\n")
	for _, row := range []struct {
		name, kind string
		values     []string
	}{
		{"errorCodes", "", errorCodes(t)},
		{"refusalReasons", "", refusalReasons(t)},
		{"unstoredReasons", "UnstoredReason", controller.UnstoredReasons()},
		{"refusals", "Refusal", compile.Codes()},
		{"limitKeys", "LimitKey", limitKeys()},
		{"transitionKinds", "TransitionKind", store.Kinds()},
		{"targetNouns", "TargetNoun", store.TargetNouns()},
		{"candidateStatuses", "CandidateStatus", store.CandidateStatuses()},
		{"overrideTypes", "OverrideType", store.OverrideTypes()},
		{"overrideControls", "OverrideControl", store.OverrideControls()},
		{"overrideStates", "OverrideState", store.OverrideStates()},
		{"admissions", "Admission", controller.Admissions()},
		{"decisions", "Decision", monitor.Decisions()},
		{"stages", "Stage", monitor.Stages()},
		{"severities", "Severity", monitor.Severities()},
		{"alerts", "Alert", alerts()},
		{"unchecked", "Unchecked", compile.Unchecked()},
		{"checks", "Check", compile.Checks()},
		{"unpreviewed", "Unpreviewed", unpreviewed()},
		{"controls", "Control", policy.Controls()},
		{"frames", "Frame", compile.Frames()},
		{"referrers", "Referrer", compile.Referrers()},
		{"methods", "Method", methods},
		{"rateKeys", "RateKey", compile.RateKeys()},
		{"schemaKeywords", "SchemaKeyword", compile.SchemaKeywords()},
		{"permissions", "Permission", store.PermAll.Names()},
		{"quietReads", "", controller.DefaultIgnoredReads()},
	} {
		items := make([]string, len(row.values))
		for i, value := range row.values {
			items[i] = contractQuote(value)
		}
		contractList(&b, row.name, row.kind, items)
	}
	for _, row := range []struct {
		name, kind string
		values     []int
	}{
		{"trafficWindows", "TrafficWindow", windows()},
		{"schemaVersions", "", policy.SchemaVersions()},
	} {
		items := make([]string, len(row.values))
		for i, value := range row.values {
			items[i] = strconv.Itoa(value)
		}
		contractList(&b, row.name, row.kind, items)
	}
	for _, row := range []struct {
		name  string
		value int64
	}{
		{"trafficBars", bars},
		{"maxTrialSeconds", controller.MaxConfirmSeconds},
		{"minRuleSeconds", store.MinOverrideSeconds},
		{"maxRuleSeconds", store.MaxOverrideSeconds},
		{"minRuleCount", minRuleCount},
		{"maxRuleCount", compile.MaxRateCount},
		{"maxRules", store.MaxActiveOverrides},
		{"maxSubjectChars", policy.MaxSubjectLength},
		{"maxReasonChars", store.MaxReason},
		{"maxIDChars", policy.MaxIDLength},
		{"minPasswordChars", minPasswordRunes},
		{"maxPasswordBytes", maxPasswordBytes},
		{"writeTimeoutMs", controller.AdminWriteTimeout.Milliseconds()},
		{"pageSize", maxPageSize},
		{"maxAccounts", store.MaxBlockedAccounts},
		{"maxRanges", store.MaxBlockedAddresses},
		{"maxUnused", store.MaxUnused},
		{"maxStreams", monitor.MaxStreams},
		{"minExpiryMs", store.MinAddressExpiry.Milliseconds()},
		{"maxExpiryMs", store.MaxAddressExpiry.Milliseconds()},
		{"defaultCORSAge", policy.DefaultCORSAge},
		{"maxCORSAge", policy.MaxCORSAge},
		{"maxNesting", policy.MaxPolicyDepth + policy.MaxSchemaDepth},
	} {
		fmt.Fprintf(&b, "export const %s = %d\n", row.name, row.value)
	}
	for _, row := range []struct{ name, value string }{
		{"unrouted", policy.Unrouted},
		{"reconcileState", string(controller.StateReconcile)},
		{"idPattern", policy.IDPattern()},
		{"subjectPattern", policy.SubjectPattern()},
		{"etagPattern", `^"r(\d+)"$`},
	} {
		fmt.Fprintf(&b, "export const %s = %s\n", row.name, contractQuote(row.value))
	}
	return b.String()
}

// dashboardSource reads one Dashboard source file with LF line endings.
func dashboardSource(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "dashboard", "src", filepath.FromSlash(path)))
	if err != nil {
		t.Fatalf("reading the Dashboard source: %v", err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func TestDashboardContract(t *testing.T) {
	t.Parallel()
	text := contractText(t)
	if os.Getenv("APIWARD_UPDATE_CONTRACT") == "1" {
		path := filepath.Join("..", "..", "dashboard", "src", "shared", "contract.ts")
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatalf("writing shared/contract.ts: %v", err)
		}
		return
	}
	committed := dashboardSource(t, "shared/contract.ts")
	if committed == text {
		return
	}
	file, rendered := strings.Split(committed, "\n"), strings.Split(text, "\n")
	for i := 0; i < len(file) || i < len(rendered); i++ {
		var have, want string
		if i < len(file) {
			have = file[i]
		}
		if i < len(rendered) {
			want = rendered[i]
		}
		if have != want {
			t.Fatalf("shared/contract.ts:%d: file has %q, the render has %q; regenerate: APIWARD_UPDATE_CONTRACT=1 go test ./internal/admin",
				i+1, have, want)
		}
	}
	t.Fatalf("shared/contract.ts differs only in trailing lines: %d file lines, %d rendered; regenerate: APIWARD_UPDATE_CONTRACT=1 go test ./internal/admin",
		len(file), len(rendered))
}

func TestContractPatterns(t *testing.T) {
	t.Parallel()
	text := contractText(t)
	for _, name := range []string{"idPattern", "subjectPattern", "etagPattern"} {
		if _, err := regexp.Compile(contractString(t, text, name)); err != nil {
			t.Fatalf("%s does not compile: %v", name, err)
		}
	}
	etag := regexp.MustCompile(contractString(t, text, "etagPattern"))
	for _, n := range []int64{0, 1, 7, 1 << 40} {
		tag := policyETag(n)
		match := etag.FindStringSubmatch(tag)
		if match == nil {
			t.Errorf("etagPattern does not match %q", tag)
			continue
		}
		if back, err := strconv.ParseInt(match[1], 10, 64); err != nil || back != n {
			t.Errorf("etagPattern's group of %q is %q, want %d", tag, match[1], n)
		}
	}
}
