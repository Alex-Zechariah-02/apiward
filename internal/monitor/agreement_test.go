// The five readers of the security log - the start, the search, the export, the
// lookup of transitions and the verification - agree about each log: which records
// count, and whether the evidence is complete.

package monitor

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func letters(text string) []string { return strings.Split(text, "")[:len(text)] }

func newestFirst(text string) []string {
	ids := letters(text)
	slices.Reverse(ids)
	return ids
}

// lettersOf are the requests of a page, each by the first letter of its ID.
func lettersOf(r Result) (ids []string) {
	for _, item := range r.Items {
		ids = append(ids, item.RequestID[:1])
	}
	return ids
}

// complete is what the Admin API calls complete.
func complete(r Result) bool {
	return r.Next == nil && len(r.Missing) == 0 && !r.Gap && !r.Unlisted && r.Stale == nil
}

// startOn starts a log on path, and returns the requests that this start gave an
// unknown outcome and whether it could read everything.
func startOn(t *testing.T, path string, window time.Duration) (log *audit.AuditLog, unknown []string, whole bool) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	log = audit.OpenAudit(path, audit.Settings{MaxBytes: audit.DefaultAuditBytes, MaxFiles: 64, Append: true, OutcomeWindow: window})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := log.OpenErr(); err != nil {
		t.Fatal(err)
	}
	after, err := audit.ReadContent(path)
	if err != nil {
		t.Fatal(err)
	}
	added, _ := bytes.CutPrefix(after, before) // a new file, when the start sets the old one aside
	whole = true
	for line := range bytes.Lines(added) {
		var record struct {
			Kind      string            `json:"kind"`
			RequestID string            `json:"request_id"`
			Counts    map[string]uint64 `json:"counts"`
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue // ends a cut line
		}
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record.Kind == audit.RequestUnknown {
			unknown = append(unknown, record.RequestID[:1])
		}
		whole = whole && record.Counts["unreadable"] == 0
	}
	return log, unknown, whole
}

func TestReadersAgree(t *testing.T) {
	t.Parallel()
	for name, tc := range evidences() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := tc.log(t)
			for user, limit := range map[string]int{"search": 100, "pages of one": 1, "pages of two": 2, "export": ExportRows} {
				budget := int64(PageScan)
				if limit == ExportRows {
					budget = ExportScan
				}
				var got []string
				var last Result
				for more := true; more; more = last.Next != nil {
					var err error
					if last, err = folderWalk(path, "").search(t.Context(), last.Next, Query{}, limit, budget); err != nil {
						t.Fatalf("%s: %v", user, err)
					}
					got = append(got, lettersOf(last)...)
				}
				if !slices.Equal(got, letters(tc.shown)) || complete(last) == tc.partial {
					t.Errorf("%s: requests %v, complete %t (missing %v, gap %t); want %q and %t", user, got, complete(last), last.Missing, last.Gap, tc.shown, !tc.partial)
				}
			}

			var paths []string
			listed, err := audit.ListFiles(path, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range listed.Files {
				paths = append(paths, f.Path())
			}
			keys := map[string]crypto.PublicKey{audittest.KeyID: audittest.Key().Public()}
			if !tc.signed {
				keys = nil
			}
			report, err := audit.VerifyChain(append(paths, path), keys)
			if valid := !tc.partial || tc.part; err != nil || report.Valid() != valid || report.Unchained != tc.unchained || report.Excluded != tc.excluded {
				t.Errorf("verification: %+v (%v); want valid %t, %d unchained and %d excluded", report, err, valid, tc.unchained, tc.excluded)
			}

			log, unknown, whole := startOn(t, path, cmp.Or(tc.window, time.Hour))
			if !slices.Equal(unknown, letters(tc.unknown)) || whole == tc.partial {
				t.Errorf("start: unknown outcomes %v, all read %t; want %q and %t", unknown, whole, tc.unknown, !tc.partial)
			}

			want := map[string]audit.Trace{}
			open := audit.TraceAbsent
			if tc.partial {
				open = audit.TraceUnknown
			}
			for _, id := range letters(tc.void + "-") {
				want[id] = open
			}
			for _, id := range letters(tc.shown) {
				want[id] = audit.TraceFound
				if strings.Contains(tc.broken, id) {
					want[id] = open
				}
			}
			wanted := map[string]audit.TransitionMatch{}
			move := func(id string) string { return cmp.Or(tc.moves[id], id) }
			for id := range want {
				wanted[move(id)] = audit.TransitionMatch{Kind: audit.TransitionCommitted}
			}
			traces, err := log.FindTransitions(t.Context(), wanted)
			if err != nil {
				t.Fatal(err)
			}
			for id, trace := range want {
				if traces[move(id)] != trace {
					t.Errorf("lookup of %s: %d, want %d", id, traces[move(id)], trace)
				}
			}

			result, err := SearchLog(t.Context(), log, nil, Query{}, 100, PageScan)
			if err != nil || !slices.Equal(lettersOf(result), append(newestFirst(tc.unknown), letters(tc.shown)...)) || complete(result) == tc.partial {
				t.Errorf("search after the start: requests %v, complete %t (%v); want %q before %q", refsOf(result.Items), complete(result), err, tc.unknown, tc.shown)
			}
		})
	}
}
