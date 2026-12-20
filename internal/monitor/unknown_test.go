// Crash-reconciled request.outcome_unknown projection and security log search tests.

package monitor

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestSecurityLogSearchOutcomeUnknown(t *testing.T) {
	t.Parallel()
	if !ValidDecision("unknown") {
		t.Fatal("ValidDecision(\"unknown\") = false, want true")
	}
	if got := View(audit.Event{Kind: audit.RequestUnknown}); got.Decision != "unknown" || got.Stage != "forward" {
		t.Fatalf("View(request.outcome_unknown without decision) = decision %q stage %q, want unknown/forward", got.Decision, got.Stage)
	}
	if got := View(audit.Event{Decision: "unknown"}); got.Decision != "unknown" {
		t.Fatalf("View(decision=unknown) = %q, want unknown", got.Decision)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	at := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	ref := "000000000000000000000000000000ab"
	records := []audit.Event{
		{
			ID: "e-admit", Time: at, Kind: audit.RequestAdmitted, RequestID: ref,
			Stage: "AUDIT", Decision: "admit", Method: http.MethodGet, Path: "/a/x",
			Operation: "read-a", API: "a", Subject: "bob", ClientAddress: "127.0.0.1",
		},
		{
			ID: "e-unknown", Time: at.Add(time.Second), Kind: audit.RequestUnknown, RequestID: ref,
			Decision: "unknown", Method: http.MethodGet, Path: "/a/x",
			Operation: "read-a", API: "a", Subject: "bob", ClientAddress: "127.0.0.1", Reason: "unclean_stop",
		},
	}
	var content []byte
	for _, r := range records {
		line, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		content = append(content, line...)
		content = append(content, '\n')
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	all, err := Search(t.Context(), []string{path}, nil, Query{}, 50, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Items) != 1 || all.Items[0].RequestID != ref || all.Items[0].Decision != "unknown" || all.Items[0].Stage != "forward" {
		t.Fatalf("unfiltered search = %+v, want one unknown item for %s at stage forward", all.Items, ref)
	}

	onlyUnknown, err := Search(t.Context(), []string{path}, nil, Query{Filter: Filter{decision: "unknown"}}, 50, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyUnknown.Items) != 1 || onlyUnknown.Items[0].RequestID != ref {
		t.Fatalf("decision=unknown = %+v, want %s", onlyUnknown.Items, ref)
	}

	onlyRefused, err := Search(t.Context(), []string{path}, nil, Query{Filter: Filter{decision: "refused"}}, 50, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyRefused.Items) != 0 {
		t.Fatalf("decision=refused = %+v, want empty", onlyRefused.Items)
	}
}
