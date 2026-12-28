// What a verification reports of breaks, excluded ranges and files that are not given.
package audit

import (
	"bytes"
	"crypto"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func TestVerifyReportsTheFirstBreak(t *testing.T) {
	t.Parallel()
	const (
		altered    = ": offset 0: the records before this chain record were altered, added or removed"
		unanchored = ": run 0000000000000001 starts here without a verifiable checkpoint; earlier records of this run cannot be checked"
	)
	for name, tc := range map[string]struct {
		batches  []string // the request of each batch, "|" for a rotation, "!" for a checkpoint
		open     bool     // the first batch has no trailer
		signed   bool
		numbered bool     // schema 10
		change   []string // the requests that are altered
		given    []int    // the files, by their place
		problems []string // "#" and a place stand for a file
		anchored []string
		missing  []string
	}{
		"two altered batches":                {batches: []string{"one", "two", "three", "|", "four"}, change: []string{"one", "three"}, given: []int{0, 1}, problems: []string{"#0" + altered}},
		"no trailer before a rotation":       {batches: []string{"one", "|", "two"}, open: true, given: []int{0, 1}, problems: []string{"#0: offset 0: the run goes on after a batch without a trailer"}},
		"a file given twice":                 {batches: []string{"one", "|", "two"}, given: []int{1, 1}, problems: []string{"#1" + unanchored, "#1" + altered}, missing: []string{"#0"}},
		"altered after its anchor":           {batches: []string{"one", "|", "two"}, signed: true, change: []string{"two"}, given: []int{1}, problems: []string{"#1" + altered}, anchored: []string{"#1"}},
		"numbered, altered after its anchor": {batches: []string{"one", "|", "two"}, numbered: true, signed: true, change: []string{"two"}, given: []int{1}, problems: []string{"#1" + altered}, anchored: []string{"#1"}},
		"signed after a missing file":        {batches: []string{"one", "|", "two", "|", "three"}, signed: true, given: []int{0, 2}, anchored: []string{"#2"}, missing: []string{"#1"}},
		"a checkpoint after a break":         {batches: []string{"one", "!"}, signed: true, change: []string{"one"}, given: []int{0}, problems: []string{"#0" + altered, "#0: run 0000000000000001 has no verifiable checkpoint; its records are not signed by any given key"}},
		"after a missing file":               {batches: []string{"one", "|", "two", "|", "three"}, given: []int{0, 2}, problems: []string{"#2" + unanchored}, missing: []string{"#1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := audittest.NewLog(9)
			if tc.numbered {
				l = audittest.NewLog(10)
			}
			l.Signed = tc.signed
			for i, request := range tc.batches {
				switch {
				case request == "|":
					l.Rotate()
				case request == "!":
					l.Batch(l.Checkpoint())
				case i == 0 && tc.open:
					l.Open(audittest.Admitted(request))
				default:
					l.Batch(audittest.Admitted(request))
				}
			}
			path := l.Save(t)
			paths := append(rotated(t, path), path)
			for _, request := range tc.change {
				for _, p := range paths {
					changed := bytes.Replace(readBytes(t, p), []byte(`"`+request+`"`), []byte(`"`+strings.ToUpper(request)+`"`), 1)
					if err := os.WriteFile(p, changed, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			var given []string
			for _, i := range tc.given {
				given = append(given, paths[i])
			}
			var keys map[string]crypto.PublicKey
			if tc.signed {
				keys = map[string]crypto.PublicKey{audittest.KeyID: audittest.Key().Public()}
			}
			got, err := VerifyChain(given, keys)
			if err != nil {
				t.Fatal(err)
			}
			for what, pair := range map[string][2][]string{"problems": {got.Problems, tc.problems}, "anchored files": {got.Anchored, tc.anchored}, "missing files": {got.Missing, tc.missing}} {
				for i := range pair[0] {
					for n, p := range paths {
						pair[0][i] = strings.Replace(strings.Replace(pair[0][i], p, fmt.Sprintf("#%d", n), 1), filepath.Base(p), fmt.Sprintf("#%d", n), 1)
					}
				}
				if !slices.Equal(pair[0], pair[1]) {
					t.Errorf("%s %q, want %q", what, pair[0], pair[1])
				}
			}
		})
	}
}

func TestVerifyRanges(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(10)
	at := l.Batch(audittest.Committed("void"))
	old := l.Rotate()
	l.Run(10)
	l.Batch(audittest.Excluded("sync_failed", old.Name, at))
	l.Raw("{")
	path := l.Save(t)
	got, err := VerifyChain([]string{filepath.Join(filepath.Dir(path), old.Name), path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Valid() || got.Unchained != 1 || !bytes.Contains(data, []byte(`"excluded_records":2`)) {
		t.Errorf("report %s, want it valid with one unchained and two excluded records", data)
	}
}

func TestVerifyConflict(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Replaced("sync_failed", "missing.log", 1))
	got, err := VerifyChain([]string{l.Save(t)}, nil)
	if err != nil || len(got.Problems) != 1 || !strings.HasPrefix(got.Problems[0], "missing.log: offset 1: ") {
		t.Errorf("a recovery of a missing file: %+v %v", got, err)
	}
}

// A part of a log can start with the recovery of a file that is not given, as it can
// go on from one. A file that is missing between two given ones is a problem.
func TestVerifyPartAfterAReplacement(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Admitted("old"))
	at := l.Batch(audittest.Committed("void")).Start
	l.Rotate()
	replaced := l.Rotate()
	l.Run(9)
	l.Batch(audittest.Replaced(reasonSync, replaced.Name, at))
	active := l.Save(t)
	l.Rotate()
	path := l.Save(t)
	files := rotated(t, path)
	for name, tc := range map[string]struct {
		given []string
		valid bool
	}{
		"active file":   {[]string{active}, true},
		"rotated file":  {files[2:], true},
		"a hole":        {[]string{files[0], files[2]}, false},
		"the older one": {[]string{files[0], files[1]}, true},
	} {
		if report, err := VerifyChain(tc.given, nil); err != nil || (len(report.Problems) == 0) != tc.valid {
			t.Errorf("%s: %+v %v, want no problem: %t", name, report, err, tc.valid)
		}
	}
}

// A signature in the recovery batch covers only its predecessor.
func TestRecoveryCoverage(t *testing.T) {
	t.Parallel()
	l := audittest.NewLog(9)
	l.Batch(audittest.Admitted("open"))
	l.Batch(l.Checkpoint())
	offset := l.Batch(audittest.Forwarded("open"), audittest.Committed("void")).Start
	old := l.Rotate()
	l.Run(9)
	l.Batch(audittest.Event{Kind: KindLoss}, audittest.Replaced(reasonSync, old.Name, offset), l.Checkpoint())
	keys := map[string]crypto.PublicKey{audittest.KeyID: audittest.Key().Public()}
	for _, covered := range []bool{false, true} {
		if covered {
			l.Batch(l.Checkpoint())
		}
		path := l.Save(t)
		report, err := VerifyChain([]string{filepath.Join(filepath.Dir(path), old.Name), path}, keys)
		if err != nil || report.Valid() != covered || report.Excluded != 3 {
			t.Errorf("covered %v: %+v %v", covered, report, err)
		}
		if !covered {
			continue
		}
		a, unknown, _ := reopen(t, path)
		if got := traced(t, a, "void"); got[0] != TraceAbsent || !slices.Equal(unknown, []string{"open"}) {
			t.Errorf("the excluded outcome: trace %v and unknown outcomes %v, want absent and that of open", got, unknown)
		}
	}
}
