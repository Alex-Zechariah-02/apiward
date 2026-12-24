// Security log search of the final records other than a refusal or a forwarded
// request: a crash-reconciled request.outcome_unknown and a preflight.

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

// A preflight the gateway answered is found by its reference and as an
// allowed request.
func TestSecurityLogSearchFindsPreflights(t *testing.T) {
	t.Parallel()
	const ref = "000000000000000000000000000000cd"
	line, err := json.Marshal(audit.Event{
		ID: "e-preflight", Time: time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC), Kind: audit.RequestPreflight, RequestID: ref,
		Stage: "ROUTE", Decision: audit.DecisionAllowed, Status: http.StatusNoContent, Method: http.MethodOptions, Path: "/a/x",
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, filter := range []Filter{{ref: ref}, {decision: Allowed}} {
		found, err := searchPaths(t.Context(), []string{path}, nil, Query{Filter: filter}, 50, PageScan)
		if err != nil {
			t.Fatal(err)
		}
		if len(found.Items) != 1 || found.Items[0].RequestID != ref || found.Items[0].Decision != Allowed || found.Items[0].Stage != "route" {
			t.Errorf("search %+v = %+v, want the preflight", filter, found.Items)
		}
	}
}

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

	all, err := searchPaths(t.Context(), []string{path}, nil, Query{}, 50, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Items) != 1 || all.Items[0].RequestID != ref || all.Items[0].Decision != "unknown" || all.Items[0].Stage != "forward" {
		t.Fatalf("unfiltered search = %+v, want one unknown item for %s at stage forward", all.Items, ref)
	}

	onlyUnknown, err := searchPaths(t.Context(), []string{path}, nil, Query{Filter: Filter{decision: "unknown"}}, 50, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyUnknown.Items) != 1 || onlyUnknown.Items[0].RequestID != ref {
		t.Fatalf("decision=unknown = %+v, want %s", onlyUnknown.Items, ref)
	}

	onlyRefused, err := searchPaths(t.Context(), []string{path}, nil, Query{Filter: Filter{decision: "refused"}}, 50, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyRefused.Items) != 0 {
		t.Fatalf("decision=refused = %+v, want empty", onlyRefused.Items)
	}
}
