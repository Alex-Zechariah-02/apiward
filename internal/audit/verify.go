// Verifying the chain: the batches of the files in order, as the common reader
// judges them, and every audit.checkpoint signature with the gateway's public
// keys. The first break of a run is a problem, and what follows from it is none.
// Incomplete batches (an unclean stop) are reported as unchained, and those that
// a recovery took out of the log as excluded, not as tampered. A compressed
// file's content is checked against the SHA-256 in its header. A file named by
// the next file's audit.rotated record that was neither given nor evicted (an
// audit.evicted record names it) is reported missing.

package audit

import (
	"cmp"
	"context"
	"crypto"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// ChainReport is what VerifyChain found.
type ChainReport struct {
	Records     int      `json:"records"`
	Chains      int      `json:"chain_records"`
	Checkpoints int      `json:"checkpoints"`
	Unchained   int      `json:"unchained_records"`
	Anchored    []string `json:"anchored_files"`
	Problems    []string `json:"problems"`
	Missing     []string `json:"missing_files"`
	Excluded    int      `json:"excluded_records"`
}

// Valid reports whether nothing was found altered or missing.
func (r ChainReport) Valid() bool { return len(r.Problems) == 0 && len(r.Missing) == 0 }

// verifier is the state carried from batch to batch, across files.
type verifier struct {
	keys   map[string]crypto.PublicKey
	report ChainReport
	file   string
	origin string // the file where the current run, or the given part of it, starts
	boot   string
	failed bool   // the run is broken, and its problem reported
	open   string // where the last incomplete batch starts
	phase  runPhase
	// chained names the files of the run's audit.evicted records, and claims
	// holds a problem for each of its recoveries, that no checkpoint signs yet.
	chained, claims []string
	// evicted names the files audit.evicted records name (with keys given,
	// only once a verified checkpoint signs a chain head covering them);
	// excluded names those that a recovery took records from.
	evicted, excluded map[string]bool
	// ended is the name of each run that finished: it never starts again.
	ended map[string]bool
}

// VerifyChain checks the files, oldest first, with the checkpoint keys by
// key ID (Ed25519 or ECDSA P-256 public keys).
func VerifyChain(paths []string, keys map[string]crypto.PublicKey) (ChainReport, error) {
	v := &verifier{keys: keys, report: ChainReport{Anchored: []string{}, Problems: []string{}, Missing: []string{}}, evicted: map[string]bool{}, excluded: map[string]bool{}, ended: map[string]bool{}}
	h := newHistory(&Opener{}, activeOf(paths))
	for _, path := range paths {
		s := source{path: path, file: securitylog.File{Dir: filepath.Dir(path), Name: filepath.Base(path), Packed: strings.HasSuffix(path, securitylog.PackedSuffix)}}
		var damage error
		if s.file.Packed {
			var err error
			damage, err = readPacked(path, func(input io.Reader) error {
				_, err := io.Copy(io.Discard, input)
				return err
			})
			if err != nil {
				return v.report, err
			}
		}
		if damage != nil {
			v.problem(path, damage.Error())
		}
		h.add(s, damage == nil)
	}
	if _, err := h.heads(context.Background(), len(h.list), func(*source) bool { return true }); err != nil {
		return v.report, err
	}
	err := h.scan(context.Background(), 0, len(h.list), func(s *source, b *Batch) {
		v.file = s.path
		v.batch(b)
	})
	if err != nil {
		return v.report, err
	}
	v.endRun()
	// The first file's predecessor is not checked: a subset may be given.
	for i := 1; i < len(h.list); i++ {
		if name := h.list[i].previous(); h.missing(name) && !v.evicted[name] {
			v.report.Missing = append(v.report.Missing, name)
		}
	}
	h.known.Absent(func(name string) bool { return !h.missing(name) || v.evicted[name] || h.precedes(name) })
	for _, c := range h.known.Conflicts() {
		v.problem(position(c.File, c.Offset), c.Reason)
	}
	return v.report, nil
}

// precedes reports whether name is a file of the log from before the first one of
// the list, which can be a part of the log.
func (h *history) precedes(name string) bool {
	active := activeOf([]string{name})
	if active == "" || len(h.list) == 0 {
		return false
	}
	file, _ := securitylog.Parse(name, active)
	first := h.list[0].file.Plain()
	oldest, rotated := securitylog.Parse(first, active)
	return first == active || rotated && securitylog.LowFirst.Compare(file, oldest) < 0
}

// activeOf is the name of the log's active file as a rotated one of paths tells it.
// Without one it is "": a file can be a copy with a name of its own.
func activeOf(paths []string) string {
	const stamp = len("-2006-01-02T15-04-05.000")
	for _, path := range paths {
		name := strings.TrimSuffix(filepath.Base(path), securitylog.PackedSuffix)
		if active := strings.TrimSuffix(name, filepath.Ext(name)); rotationOf(name, active) {
			return active
		}
		for i := range max(len(name)-stamp+1, 0) {
			if active := name[:i] + name[i+stamp:]; name[i] == '-' && rotationOf(name, active) {
				return active
			}
		}
	}
	return ""
}

func rotationOf(name, active string) bool {
	_, rotated := securitylog.Parse(name, active)
	return rotated
}

func position(file string, offset int64) string { return fmt.Sprintf("%s: offset %d", file, offset) }

func (v *verifier) problem(where, reason string) {
	v.report.Problems = append(v.report.Problems, where+": "+reason)
}

func (v *verifier) batch(b *Batch) {
	n := b.physical()
	v.report.Records += n
	if b.Trailer != nil {
		v.report.Chains++
	}
	switch b.State {
	case BatchExcluded:
		v.excluded[b.File] = true
		v.report.Excluded += n
		return
	case BatchIncomplete, BatchLegacy:
		v.report.Unchained += n
	case BatchWhole, BatchCorrupt, BatchUnsupported:
	}
	v.enter(b)
	switch {
	case b.State == BatchIncomplete:
		v.open = position(v.file, b.Start)
		return
	case b.State == BatchCorrupt || b.State == BatchUnsupported || b.Broken && !v.failed:
		v.failure(b)
	}
	for i := range b.Lines {
		if b.Lines[i].Kind == KindCheckpoint {
			v.checkpoint(b, &b.Lines[i])
		}
	}
	if v.phase.anchoring() {
		v.reportUnanchored()
	}
	if !b.authoritative() {
		return
	}
	// A checkpoint in this batch covers only what is before it.
	for i := range b.Lines {
		l := &b.Lines[i]
		switch {
		case l.Kind == KindEvicted && len(v.keys) == 0:
			v.evicted[l.Control.File] = true
		case l.Kind == KindEvicted:
			v.chained = append(v.chained, l.Control.File)
		case len(v.keys) > 0 && l.replaces() && v.excluded[l.Control.File]:
			v.claims = append(v.claims, position(v.file, l.Start)+": no verified checkpoint covers the recovery of "+l.Control.File)
		}
	}
}

// endRun finishes the current run; a run without a name is never remembered.
func (v *verifier) endRun() {
	v.finishRun()
	if v.boot != "" {
		v.ended[v.boot] = true
	}
}

// enter makes the run of b the current one, or notes that it goes on after a
// file that was not read. A line without a run belongs to the run around it.
func (v *verifier) enter(b *Batch) {
	apart := b.Anchor != AnchorChain && !b.Broken
	switch {
	case v.phase == runEmpty || b.Run != "" && b.Run != v.boot:
		v.endRun()
		if v.ended[b.Run] {
			v.problem(position(v.file, b.Start), "the run goes on after another run")
		}
		v.origin, v.boot, v.phase, v.failed = v.file, b.Run, runUnsigned, false
		apart = apart || (b.State == BatchCorrupt || b.State == BatchLegacy) && b.inside()
	case !apart || b.Anchor == AnchorNone && v.phase == runUnanchored:
		return
	default:
		// No later checkpoint of the run covers what is before that file.
		v.report.Problems = append(v.report.Problems, v.claims...)
		v.origin, v.claims, v.chained = v.file, nil, nil
	}
	if apart {
		v.phase = runAnchoring
	}
}

// failure reports the first break of a run, and later ones that do not follow from it.
func (v *verifier) failure(b *Batch) {
	where, reason := position(v.file, b.Start), b.Reason
	switch {
	case v.failed && reason == reasonDigest:
		return
	case b.State == BatchUnsupported:
		reason = fmt.Sprintf("unsupported schema %d", b.Schema)
	case reason == "":
		where, reason = cmp.Or(v.open, where), reasonOpen
	}
	v.failed = true
	v.problem(where, reason)
}
