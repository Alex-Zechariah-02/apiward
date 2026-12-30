// The tamper-evident chain. Each written batch extends a SHA-256 chain,
// h(n) = SHA-256(h(n-1) || the batch's bytes), and ends with an audit.chain
// record carrying h(n); the chain starts again at zero at each start of the
// gateway. Once a minute, at each rotation and at a clean stop an
// audit.checkpoint record carries the head signed with the gateway's identity
// key, so a copy of a checkpoint kept off the host bounds what anyone could
// later rewrite (AWS CloudTrail digest files, RFC 5848 signed syslog). Someone
// with root on the host holds the key and can rewrite and re-sign the tail;
// only checkpoints copied off the host bound that.

package audit

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"time"
)

// CheckpointInterval is how often a signed checkpoint is written.
const CheckpointInterval = time.Minute

// Signer signs a checkpoint's message and names its key; nil writes no
// checkpoints (an identity assertion turned off), the chain still runs.
type Signer func(message []byte) (kid string, signature []byte, err error)

// checkpointMessage is what a checkpoint signs: the boot ID and the head.
func checkpointMessage(boot, head string) []byte {
	return []byte("apiward audit checkpoint\n" + boot + "\n" + head + "\n")
}

// link returns SHA-256(head || batch), one link of the chain.
func link(head [sha256.Size]byte, batch []byte) [sha256.Size]byte {
	sum := sha256.New()
	sum.Write(head[:])
	sum.Write(batch)
	var out [sha256.Size]byte
	copy(out[:], sum.Sum(nil))
	return out
}

// The trailer carries the new head but is outside its own digest.
func (p *prepared) chain(a *AuditLog) {
	p.head = link(a.head, p.data)
	p.appendEvent(a.stamp(Event{Kind: KindChain, Digest: hex.EncodeToString(p.head[:])}))
}

// checkpoint returns the signed checkpoint of head, or false without a
// signer or when signing failed, which it logs: the chain goes on unsigned.
func (a *AuditLog) checkpoint(head [sha256.Size]byte) (Event, bool) {
	if a.signer == nil {
		return Event{}, false
	}
	digest := hex.EncodeToString(head[:])
	kid, signature, err := a.signer(checkpointMessage(a.boot, digest))
	if err != nil {
		diagnose(slog.LevelError, "audit checkpoint not signed", "error", err)
		return Event{}, false
	}
	return a.stamp(Event{Kind: KindCheckpoint, Digest: digest, Target: kid, Signature: base64.RawURLEncoding.EncodeToString(signature)}), true
}

// writeCheckpoint writes the checkpoint that is due. The log has told a refusal
// already, by its state.
func (a *AuditLog) writeCheckpoint() {
	e, ok := a.checkpoint(a.head)
	if !ok {
		return
	}
	if err := a.writeOwn(&auditEntry{event: e}, internalBatch); err != nil && !refusal(err) {
		diagnose(slog.LevelWarn, "audit checkpoint not written; the next one signs the chain again", "error", err)
	}
}

// Checkpoint is the last synced signed checkpoint, returned by GET /admin/status
// for off-host anchoring.
type Checkpoint struct {
	Boot      string    `json:"boot"`
	SHA256    string    `json:"sha256"`
	Kid       string    `json:"kid"`
	Signature string    `json:"signature"`
	Time      time.Time `json:"time"`
}

// ChainBatches is the number of audit.chain records written and synced since start.
func (a *AuditLog) ChainBatches() uint64 { return a.chainBatches.Load() }

// Checkpoint returns the last synced signed checkpoint, or nil before the first
// checkpoint or when signing is disabled.
func (a *AuditLog) Checkpoint() *Checkpoint {
	cp := a.lastCheckpoint.Load()
	if cp == nil {
		return nil
	}
	snapshot := *cp
	return &snapshot
}
