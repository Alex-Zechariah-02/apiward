// Checkpoint and anchor verification for VerifyChain: signature checks,
// mid-run anchoring and per-run signed coverage accounting, through the
// run's one phase.

package audit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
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

// anchoring reports whether the run still needs its anchor.
func (p runPhase) anchoring() bool { return p == runAnchoring || p == runRefused }

// anchor verifies the first checkpoint of a mid-run rotated file by signature
// only so later chain records of the run can be checked from its digest.
func (v *verifier) anchor(r chainLine) {
	v.report.Checkpoints++
	if v.phase == runRefused {
		return
	}
	v.phase = runRefused
	head, ok := parseDigest(r.Digest)
	if !ok {
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(r.Signature)
	key := v.keys[r.Target]
	if key == nil || err != nil || !checkpointSigned(key, checkpointMessage(v.boot, r.Digest), signature) {
		return
	}
	v.head = head
	v.markVerified()
	v.report.Anchored = append(v.report.Anchored, v.origin)
}

func (v *verifier) markVerified() {
	v.phase = runSigned
	for _, name := range v.runChained {
		v.evicted[name] = true
	}
	v.runChained = nil
}

func (v *verifier) finishRun() {
	if v.phase.anchoring() {
		v.reportUnanchored()
	}
	if len(v.keys) > 0 && v.phase == runUnsigned {
		name := v.boot
		if name == "" {
			name = "unknown"
		}
		v.report.Problems = append(v.report.Problems, fmt.Sprintf("%s: run %s has no verifiable checkpoint; its records are not signed by any given key", v.origin, name))
	}
	v.phase, v.runEvicted, v.runChained = runEmpty, nil, nil
}

func (v *verifier) reportUnanchored() {
	v.report.Problems = append(v.report.Problems, fmt.Sprintf("%s: run %s starts here without a verifiable checkpoint; earlier records of this run cannot be checked", v.origin, v.boot))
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

func (v *verifier) checkpoint(r chainLine, where string) {
	v.report.Checkpoints++
	signature, err := base64.RawURLEncoding.DecodeString(r.Signature)
	key := v.keys[r.Target]
	switch {
	case r.Digest != hex.EncodeToString(v.head[:]):
		v.report.Problems = append(v.report.Problems, where+": the checkpoint does not name the chain head before it")
	case key == nil:
		v.report.Problems = append(v.report.Problems, where+": the checkpoint's key "+r.Target+" is not among the keys given")
	case err != nil || !checkpointSigned(key, checkpointMessage(v.boot, r.Digest), signature):
		v.report.Problems = append(v.report.Problems, where+": the checkpoint's signature does not verify")
	default:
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
