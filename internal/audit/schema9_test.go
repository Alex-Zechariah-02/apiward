// The present readers on a security log that a gateway of schema 9 left: each
// fixture in testdata/schema9 is opened as a fresh copy. The files are the only
// ones of that schema that a later version can still be tested with, so they
// never change.

package audit

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// copiedRotation is the rotation that the fixture "copies" holds in both forms.
const copiedRotation = "audit-2026-12-26T17-11-30.561.log"

func fixtureID(letter string) string { return letter + "0000000000000000000000000000001" }

func fixtureKeys(t *testing.T) map[string]crypto.PublicKey {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(audittest.Schema9, "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		Keys []struct{ Kid, X string }
	}
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, key := range set.Keys {
		public, err := base64.RawURLEncoding.DecodeString(key.X)
		if err != nil || len(public) != ed25519.PublicKeySize {
			t.Fatalf("key %s holds %d bytes: %v", key.Kid, len(public), err)
		}
		keys[key.Kid] = ed25519.PublicKey(public)
	}
	return keys
}

// The fixtures are what the gateway wrote, byte for byte, on every system and
// after every checkout.
func TestSchema9BytesStay(t *testing.T) {
	t.Parallel()
	const list = "SHA256SUMS"
	file, err := os.Open(filepath.Join(audittest.Schema9, list))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	want := map[string]string{}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		sum, name, found := strings.Cut(lines.Text(), "  ")
		if !found {
			t.Fatalf("%s holds %q", list, lines.Text())
		}
		want[name] = sum
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	files := os.DirFS(audittest.Schema9)
	if err := fs.WalkDir(files, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || name == list {
			return err
		}
		data, err := fs.ReadFile(files, name)
		sum := sha256.Sum256(data)
		got[name] = hex.EncodeToString(sum[:])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Errorf("the fixtures hold\n%v\nwant\n%v", got, want)
	}
}

func TestSchema9Verifies(t *testing.T) {
	t.Parallel()
	const (
		unanchored = "starts here without a verifiable checkpoint"
		forged     = "the checkpoint's signature does not verify"
		altered    = "were altered, added or removed"
	)
	keys := fixtureKeys(t)
	for name, tc := range map[string]struct {
		fixture string
		signed  bool     // verified with the public key
		skip    int      // the oldest files that are not given
		gone    []string // the files deleted first
		tamper  bool     // alter one byte of an ordinary event while keeping its chain trailer
		want    ChainReport
		problem string // the only one
	}{
		"clean stop":                {fixture: "clean", want: ChainReport{Records: 6, Chains: 3}},
		"altered event":             {fixture: "unclean", tamper: true, want: ChainReport{Records: 6, Chains: 3}, problem: altered},
		"unclean stop":              {fixture: "unclean", want: ChainReport{Records: 6, Chains: 3}},
		"signed rotation":           {fixture: "rotation-signed", signed: true, want: ChainReport{Records: 17, Chains: 7, Checkpoints: 2}},
		"signed suffix":             {fixture: "rotation-signed", signed: true, skip: 1, want: ChainReport{Records: 7, Chains: 2, Checkpoints: 2, Anchored: []string{"audit.log"}}},
		"missing checkpoint":        {fixture: "checkpoint-missing", signed: true, want: ChainReport{Records: 16, Chains: 7, Checkpoints: 1}},
		"missing checkpoint suffix": {fixture: "checkpoint-missing", signed: true, skip: 1, want: ChainReport{Records: 6, Chains: 2, Checkpoints: 1}, problem: unanchored},
		"altered checkpoint":        {fixture: "checkpoint-altered", signed: true, want: ChainReport{Records: 17, Chains: 7, Checkpoints: 2}, problem: forged},
		"altered checkpoint suffix": {fixture: "checkpoint-altered", signed: true, skip: 1, want: ChainReport{Records: 7, Chains: 2, Checkpoints: 2}, problem: unanchored},
		"closing without its chain": {fixture: "closing-unchained", want: ChainReport{Records: 7, Chains: 3, Unchained: 1}},
		"replaced file":             {fixture: "recovered-replaced", want: ChainReport{Records: 13, Chains: 6}},
		"space again":               {fixture: "recovered-space", want: ChainReport{Records: 10, Chains: 5}},
		"torn record":               {fixture: "recovered-torn", want: ChainReport{Records: 12, Chains: 5, Unchained: 1}},
		"plain copy":                {fixture: "copies", want: ChainReport{Records: 9, Chains: 4}},
		"compressed copy":           {fixture: "copies", gone: []string{copiedRotation}, want: ChainReport{Records: 9, Chains: 4}},
		"missing archive":           {fixture: "archive-missing", want: ChainReport{Records: 9, Chains: 4}, problem: unanchored},
		"another archive":           {fixture: "archive-changed", want: ChainReport{Records: 17, Chains: 8}},
		"documented eviction":       {fixture: "evicted", signed: true, want: ChainReport{Records: 25, Chains: 11, Checkpoints: 2}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := audittest.Open(t, tc.fixture, tc.gone...)
			if tc.tamper {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				text := string(data)
				at := strings.LastIndex(text, `"cust-001"`)
				if at < 0 {
					t.Fatal("fixture holds no event subject to alter")
				}
				changed := text[:at] + `"cust-002"` + text[at+len(`"cust-001"`):]
				if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rotations, err := RotatedFiles(path, DefaultArchive(path))
			if err != nil {
				t.Fatal(err)
			}
			var paths []string
			for _, f := range rotations[tc.skip:] {
				paths = append(paths, f.Path())
			}
			var given map[string]crypto.PublicKey
			if tc.signed {
				given = keys
			}
			got, err := VerifyChain(append(paths, path), given)
			if err != nil {
				t.Fatal(err)
			}
			problems := got.Problems
			if tc.problem == "" && len(problems) > 0 || tc.problem != "" && (len(problems) != 1 || !strings.Contains(problems[0], tc.problem)) {
				t.Errorf("problems %q, want %q only", problems, tc.problem)
			}
			for i, file := range got.Anchored {
				got.Anchored[i] = filepath.Base(file)
			}
			got.Problems, tc.want.Problems, tc.want.Missing = nil, nil, []string{}
			if tc.want.Anchored == nil {
				tc.want.Anchored = []string{}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("report %+v, want %+v", got, tc.want)
			}
		})
	}
}

// One start on each fixture: the records it adds before it serves a request, and
// what a lookup then knows of the transitions. "closing without its chain"
// reflects the present schema 9 reader; the schema 10 reader requires a chain
// trailer on audit.closed and must update that case to reconcile request b.
func TestSchema9Starts(t *testing.T) {
	t.Parallel()
	unknown := func(letter string) []string {
		return []string{
			RequestUnknown + " " + fixtureID(letter) + " " + DecisionUnknown + " unclean_stop",
			"audit.reconciled 1",
		}
	}
	for name, tc := range map[string]struct {
		fixture string
		gone    []string
		wrote   []string
		traces  map[string]Trace
	}{
		"clean stop":                {fixture: "clean"},
		"unclean stop":              {fixture: "unclean", wrote: unknown("b")},
		"signed rotation":           {fixture: "rotation-signed", traces: map[string]Trace{"kept": TraceFound}},
		"closing without its chain": {fixture: "closing-unchained"},
		"replaced file":             {fixture: "recovered-replaced", wrote: unknown("b"), traces: map[string]Trace{"kept": TraceFound, "voided": TraceAbsent}},
		"space again":               {fixture: "recovered-space", wrote: unknown("b"), traces: map[string]Trace{"kept": TraceFound, "refused": TraceAbsent}},
		"torn record":               {fixture: "recovered-torn", traces: map[string]Trace{"kept": TraceFound, "voided": TraceAbsent}},
		"plain copy":                {fixture: "copies", gone: []string{copiedRotation + securitylog.PackedSuffix}, wrote: unknown("b"), traces: map[string]Trace{"kept": TraceFound}},
		"compressed copy":           {fixture: "copies", gone: []string{copiedRotation}, wrote: unknown("b"), traces: map[string]Trace{"kept": TraceFound}},
		"missing archive":           {fixture: "archive-missing", wrote: unknown("b"), traces: map[string]Trace{"kept": TraceFound, "archived": TraceUnknown}},
		"another archive":           {fixture: "archive-changed", wrote: unknown("b"), traces: map[string]Trace{"kept": TraceFound, "archived": TraceUnknown}},
		"documented eviction":       {fixture: "evicted", traces: map[string]Trace{"archived": TraceFound, "evicted": TraceAbsent}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := audittest.Open(t, tc.fixture, tc.gone...)
			before := len(fileEvents(t, path))
			settings := Settings{MaxBytes: DefaultAuditBytes, MaxFiles: 64, Append: true, OutcomeWindow: time.Minute}
			if _, err := os.Stat(ArchiveFile(path)); err == nil {
				settings.Archive = DefaultArchive(path)
			}
			a := OpenAudit(path, settings)
			t.Cleanup(func() {
				if err := a.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			if err := a.OpenErr(); err != nil {
				t.Fatal(err)
			}
			var wrote []string
			for _, e := range fileEvents(t, path)[before:] {
				if e.Kind == "audit.reconciled" {
					wrote = append(wrote, fmt.Sprintf("%s %d", e.Kind, e.Counts["outcome_unknown"]))
					continue
				}
				wrote = append(wrote, strings.TrimSpace(e.Kind+" "+e.RequestID+" "+e.Decision+" "+e.Reason))
			}
			if !slices.Equal(wrote, tc.wrote) {
				t.Errorf("the start wrote %v, want %v", wrote, tc.wrote)
			}
			wanted := map[string]TransitionMatch{}
			for id := range tc.traces {
				wanted[id] = TransitionMatch{Kind: TransitionCommitted}
			}
			traces, err := a.FindTransitions(t.Context(), wanted)
			if err != nil || !maps.Equal(traces, tc.traces) {
				t.Errorf("traces %v (%v), want %v", traces, err, tc.traces)
			}
		})
	}
}

// The two forms of one rotation list once, as the plain file.
func TestSchema9CopiesListOnce(t *testing.T) {
	t.Parallel()
	found, err := ListFiles(audittest.Open(t, "copies"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(found.Files) != 1 || found.Files[0].Name != copiedRotation || len(found.Copies) != 1 || found.Copies[0].Name != copiedRotation+securitylog.PackedSuffix {
		t.Errorf("listed %+v with the copies %+v", found.Files, found.Copies)
	}
}
