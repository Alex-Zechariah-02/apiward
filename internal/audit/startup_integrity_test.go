// Restart tests for durable recovery, rotated-file linkage and archive duplicates.

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestRotatedFilesPrefersLiveArchiveDuplicates(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"plain", "packed"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			if err := os.Mkdir(archive, 0o700); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			var copies []string
			for i := range 16 {
				at := now.Add(time.Duration(i) * time.Second)
				original := securitylog.RotatedName(path, at)
				seedEvents(t, original, Event{Kind: RequestForwarded, Time: at})
				if mode == "packed" {
					if _, err := pack(t.Context(), original, dir, unboundedArchive); err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(original); err != nil {
						t.Fatal(err)
					}
					original += securitylog.PackedSuffix
				}
				copies = append(copies, original)
				snapshotFile(t, original, filepath.Join(archive, filepath.Base(original)))
			}

			files, err := RotatedFiles(path, archive)
			if err != nil || len(files) != len(copies) {
				t.Fatalf("listed %d files, want %d: %v", len(files), len(copies), err)
			}
			for i, file := range files {
				if file.Path() != copies[i] {
					t.Errorf("%s won the duplicate tie, want %s", file.Path(), copies[i])
				}
			}

			log := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: len(copies) + 1, Append: true})
			r := newArchiver(log, Storage{Archive: archive, Plain: mode == "plain"})
			t.Cleanup(r.cancel)
			r.pass()
			if err := log.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			recorded := map[string]bool{}
			for _, event := range records(t, path) {
				if event.Kind == KindArchived && event.Target == "archive" {
					recorded[event.File] = true
				}
			}
			for _, original := range copies {
				if _, err := os.Stat(original); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("live copy %s still present or unreadable: %v", original, err)
				}
				dest := filepath.Join(archive, filepath.Base(original))
				if events := records(t, dest); len(events) != 1 || events[0].Kind != RequestForwarded {
					t.Errorf("archive copy %s has unexpected records: %v", dest, events)
				}
				if !recorded[securitylog.File{Name: filepath.Base(original)}.Plain()] {
					t.Errorf("archiving %s was not recorded", original)
				}
			}
		})
	}
}

func TestStartupTornRecordWaitsForDurableRecovery(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	seed := []byte(`{"kind":"request.admitted"`)
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	a := newLog(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	a.replaced = time.Now().Add(time.Minute)
	offset, err := a.open()
	if err != nil || offset != 0 {
		t.Fatalf("torn record offset %d: %v", offset, err)
	}
	if err := a.file.Close(); err != nil {
		t.Fatal(err)
	}
	readOnly, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a.file = readOnly
	recovery := a.reconcile(offset, nil)
	if err := readOnly.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(recovery, errDown) {
		t.Fatalf("reconciliation using a read-only file returned %v, want %v", recovery, errDown)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, seed) {
		t.Errorf("failed recovery changed the torn file to %q", data)
	}

	restartAudit(t, path, Settings{})
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, next, found := bytes.Cut(data, []byte{'\n'})
	line, _, _ := bytes.Cut(next, []byte{'\n'})
	var event Event
	if !found || json.Unmarshal(line, &event) != nil || event.Kind != KindRecovered || event.File != filepath.Base(path) || event.Offset != 0 {
		t.Errorf("first record after the torn line = %s, want audit.recovered at offset 0", line)
	}
	report, err := VerifyChain([]string{path}, nil)
	if err != nil || !report.Valid() || report.Unchained != 1 {
		t.Errorf("torn log verification = %+v (%v), want valid with one unchained line", report, err)
	}
}

func TestStartupReconcilesAcrossRotatedFiles(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"empty-active", "plain", "packed", "closed-predecessor", "closed-newest", "cutoff"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			now := time.Now().UTC()
			old := securitylog.RotatedName(path, now.Add(-2*time.Second))
			recent := securitylog.RotatedName(path, now.Add(-time.Second))
			prior := Event{Kind: RequestAdmitted, RequestID: "prior", Time: now.Add(-time.Second)}
			if mode == "closed-predecessor" {
				seedEvents(t, old, prior, Event{Kind: KindClosed, Time: prior.Time})
			} else {
				if mode == "cutoff" {
					prior.Time = now.Add(-2 * time.Minute)
				}
				seedEvents(t, old, prior)
			}
			events := []Event{
				Event{Kind: RequestAdmitted, RequestID: "unresolved", Time: now},
				Event{Kind: RequestAdmitted, RequestID: "resolved", Time: now},
			}
			if mode == "closed-newest" {
				events = append(events, Event{Kind: KindClosed, Time: now})
			}
			seedEvents(t, recent, events...)
			if mode == "packed" {
				if err := os.Mkdir(archive, 0o700); err != nil {
					t.Fatal(err)
				}
				if _, err := pack(t.Context(), recent, archive, unboundedArchive); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(recent); err != nil {
					t.Fatal(err)
				}
			}
			want := []string{"prior", "unresolved"}
			summaries := 1
			switch mode {
			case "empty-active":
				seedEvents(t, path)
				want = append(want, "resolved")
			case "plain", "packed", "closed-predecessor", "cutoff":
				seedEvents(t, path, Event{Kind: RequestForwarded, RequestID: "resolved", Time: now.Add(time.Second)})
			case "closed-newest":
				want = nil
				summaries = 0
			}
			if mode == "closed-predecessor" || mode == "cutoff" {
				want = want[1:]
			}
			restartAudit(t, path, Settings{OutcomeWindow: time.Minute, Storage: Storage{Archive: archive, Plain: true}})
			var unknown []string
			count := 0
			for _, event := range records(t, path) {
				switch event.Kind {
				case RequestUnknown:
					unknown = append(unknown, event.RequestID)
				case "audit.reconciled":
					count++
					if event.Counts["outcome_unknown"] != uint64(len(want)) {
						t.Errorf("reconciliation counts %v, want %d unknown", event.Counts, len(want))
					}
				}
			}
			if !slices.Equal(unknown, want) || count != summaries {
				t.Errorf("unknown outcomes %v, summaries %d, want %v and %d summaries", unknown, count, want, summaries)
			}
		})
	}
}

func TestStartupRestoresRotationMarker(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"missing-active", "empty-active-with-archive"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
			now := time.Now().UTC()
			first, last := securitylog.RotatedName(path, now.Add(-time.Second)), securitylog.RotatedName(path, now)
			seedEvents(t, first, Event{Kind: RequestForwarded, Time: now})
			seedEvents(t, last, Event{Kind: RequestForwarded, Time: now})
			if mode == "empty-active-with-archive" {
				seedEvents(t, path)
				if err := os.Mkdir(archive, 0o700); err != nil {
					t.Fatal(err)
				}
				if _, err := pack(t.Context(), last, archive, unboundedArchive); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(last); err != nil {
					t.Fatal(err)
				}
			}
			restartAudit(t, path, Settings{Storage: Storage{Archive: archive, Plain: true}})
			events := records(t, path)
			if len(events) == 0 || events[0].Kind != KindRotated || events[0].File != filepath.Base(last) {
				t.Errorf("first batch did not name %s: %v", filepath.Base(last), events)
			}
			files, err := RotatedFiles(path, archive)
			if err != nil || len(files) != 2 {
				t.Fatalf("rotated files %v: %v", files, err)
			}
			full, err := VerifyChain([]string{files[0].Path(), files[1].Path(), path}, nil)
			if err != nil || !full.Valid() {
				t.Errorf("complete chain = %+v (%v)", full, err)
			}
			if err := os.Remove(files[1].Path()); err != nil {
				t.Fatal(err)
			}
			gap, err := VerifyChain([]string{files[0].Path(), path}, nil)
			if err != nil || gap.Valid() || !slices.Equal(gap.Missing, []string{filepath.Base(last)}) {
				t.Errorf("chain with predecessor removed = %+v (%v)", gap, err)
			}
		})
	}
}

// seedEvents writes events as the writer encodes them, without its chain.
func seedEvents(t *testing.T, path string, events ...Event) {
	t.Helper()
	var data []byte
	for _, event := range events {
		if event.Schema == 0 {
			event.Schema = EventSchema
		}
		data = append(appendRecord(data, &event), '\n')
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func restartAudit(t *testing.T, path string, settings Settings) {
	t.Helper()
	settings.MaxBytes, settings.MaxFiles, settings.Append = DefaultAuditBytes, DefaultAuditFiles, true
	log := OpenAudit(path, settings)
	open, close := log.OpenErr(), log.Close(context.Background())
	if err := errors.Join(open, close); err != nil {
		t.Fatal(err)
	}
}
