// Checkpoint and anchor verification for VerifyChain: signature checks,
// mid-run anchoring and per-run signed coverage accounting, through the
// run's one phase.

package audit

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
)

// runPhase is where a run stands in being signed. A run starts empty, or
// anchoring when it starts mid-run in a rotated file; its first record makes
// an empty run unsigned. An anchoring run's first checkpoint either verifies
// (signed) or not (refused); an anchoring or refused run that reaches a chain
// record or its end is reported and becomes unanchored. A verified
// checkpoint makes an unsigned or unanchored run signed. The run's end, or a
// new run, empties it.
type runPhase int

const (
	runEmpty      runPhase = iota // no record of the run read yet
	runAnchoring                  // its first checkpoint, the anchor, not read yet
	runRefused                    // that anchor did not verify; later checkpoints are not tried
	runUnsigned                   // records read, no checkpoint verified
	runSigned                     // a checkpoint verified
	runUnanchored                 // reported as starting without a verifiable checkpoint
)

func (p runPhase) anchoring() bool { return p == runAnchoring || p == runRefused }

// markVerified notes that a checkpoint signs what the run holds before it.
func (v *verifier) markVerified() {
	v.phase, v.claims = runSigned, nil
	for _, name := range v.chained {
		v.evicted[name] = true
	}
	v.chained = nil
}

func (v *verifier) finishRun() {
	if v.phase.anchoring() {
		v.reportUnanchored()
	}
	if len(v.keys) > 0 && v.phase == runUnsigned {
		v.problem(v.origin, "run "+cmp.Or(v.boot, "unknown")+" has no verifiable checkpoint; its records are not signed by any given key")
	} else {
		v.report.Problems = append(v.report.Problems, v.claims...)
	}
	v.phase, v.claims, v.chained = runEmpty, nil, nil
}

func (v *verifier) reportUnanchored() {
	v.problem(v.origin, "run "+v.boot+" starts here without a verifiable checkpoint; earlier records of this run cannot be checked")
	v.phase = runUnanchored
}

func parseDigest(text string) ([sha256.Size]byte, bool) {
	var out [sha256.Size]byte
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != sha256.Size {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

// checkpoint verifies the checkpoint l of b. The first one of a run that starts
// inside a file anchors the run when it signs the head that b goes on from. The
// records of a batch that is not whole, or after a break, are not covered.
func (v *verifier) checkpoint(b *Batch, l *Line) {
	v.report.Checkpoints++
	r, where := l.Control, position(v.file, l.Start)
	signature, err := base64.RawURLEncoding.DecodeString(r.Signature)
	key := v.keys[r.Target]
	signed := key != nil && err == nil && checkpointSigned(key, checkpointMessage(v.boot, r.Digest), signature)
	names := r.Digest == hex.EncodeToString(b.Previous[:])
	switch {
	case v.phase == runRefused:
	case v.phase == runAnchoring && signed && names && b.Anchor == AnchorCheckpoint:
		v.markVerified()
		v.report.Anchored = append(v.report.Anchored, v.origin)
	case v.phase == runAnchoring:
		v.phase = runRefused
	case b.State == BatchWhole && b.Anchor != AnchorNone && !names:
		v.problem(where, "the checkpoint does not name the chain head before it")
	case key == nil:
		v.problem(where, "the checkpoint's key "+r.Target+" is not among the keys given")
	case !signed:
		v.problem(where, "the checkpoint's signature does not verify")
	case b.State == BatchWhole && !b.Broken:
		v.markVerified()
	}
}

// checkpointSigned verifies a raw signature: Ed25519 over the message, or
// ES256 (P-256, two 32-byte integers) over its SHA-256.
func checkpointSigned(key crypto.PublicKey, message, signature []byte) bool {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, message, signature)
	case *ecdsa.PublicKey:
		if len(signature) != 64 {
			return false
		}
		digest := sha256.Sum256(message)
		return ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	}
	return false
}
