// Audit event record and stage types.

package audit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const (
	// AuditQueueSize is the smallest queue; QueueSize grows it with the
	// requests a deployment admits at once.
	AuditQueueSize = 1024
	// BatchSize bounds the events one sync covers, so a slow sync
	// delays at most this many acknowledgements.
	BatchSize = 128
	// MaxLoggedPath bounds a recorded path: longer than the targets a
	// policy names in practice, short enough that a client cannot inflate
	// every record with a long request target.
	MaxLoggedPath = 256
	// MaxLoggedMethod bounds a recorded method: net/http accepts any token
	// as a method, and the longest registered one has 17 characters.
	MaxLoggedMethod = 32
	// MaxRecordBytes bounds one record, so an incomplete last record is
	// always found within this many bytes of the end of the file.
	MaxRecordBytes = 64 << 10
	// AuditDrainWait bounds what a graceful stop does after the listeners' own
	// bound; with that bound's default it keeps a stop at Docker's default 10 s.
	AuditDrainWait = 5 * time.Second
)

// QueueSize is the queue that keeps an acknowledged record of every request
// in flight from being refused for want of room: records nobody waits for
// take at most RecordRoom, three quarters, so the last quarter must hold one
// admission per request in flight.
func QueueSize(maxInFlight int64) int {
	return max(AuditQueueSize, int(ackShare*maxInFlight))
}

// EventSchema is the version of the event envelope below.
const EventSchema = 9

var (
	errAuditFailed = errors.New("audit log unavailable")
	// errSettled refuses an eviction for a write failure that the log has
	// recovered from since the file was picked.
	errSettled     = errors.New("the audit log recovered before the eviction")
	errAuditClosed = fmt.Errorf("%w: closed", errAuditFailed)
	errQueueFull   = fmt.Errorf("%w: queue full", errAuditFailed)
	// errStorageFull refuses a batch while every audit file is in use.
	errStorageFull = fmt.Errorf("%w: storage full", errAuditFailed)
)

// Event kinds written or matched in more than one place. The strings are the
// security log's record format; the controller, the operator commands, the
// pipeline and the monitor share them.
const (
	TransitionIntent    = "transition.intent"
	TransitionCommitted = "transition.committed"
	TransitionFailed    = "transition.failed"
	TransitionRejected  = "transition.rejected"
	RequestAdmitted     = "request.admitted"
	RequestForwarded    = "request.forwarded"
	RequestRejected     = "request.rejected"
	RequestUnknown      = "request.outcome_unknown"
	RequestPreflight    = "request.preflight"
	AdminRejected       = "admin.rejected"
	AdminDenied         = "admin.denied"
	KindChain           = "audit.chain"
	KindCheckpoint      = "audit.checkpoint"
	KindRotated         = "audit.rotated"
	KindRecovered       = "audit.recovered"
	KindEvicted         = "audit.evicted"
	KindArchived        = "audit.archived"
	KindLoss            = "audit.loss"
	KindClosed          = "audit.closed" // the last record of a log stopped cleanly
)

// Request decisions a record holds that more than one package writes or
// reads: forwarded, a gateway failure, an upstream with no complete answer,
// a CORS preflight the gateway answered, an admission reconciled after an
// unclean stop, a refused request and a refused preflight.
const (
	DecisionForwarded = "forwarded"
	DecisionFailed    = "failed"
	DecisionUpstream  = "upstream_failure"
	DecisionAllowed   = "allowed"
	DecisionUnknown   = "unknown"
	DecisionReject    = "reject"
	DecisionRefused   = "refused"
)

// Event is one security record. Client-controlled strings are bounded and
// JSON-encoded, so they cannot forge additional records. Credentials, bodies
// and query strings are never recorded. Subject is set only once a token has
// been verified; Actor only once an administrator has been authenticated, and
// Session is a non-secret reference to that administrator's session.
type Event struct {
	Schema    int       `json:"schema"`
	ID        string    `json:"event_id"`
	Time      time.Time `json:"time"`
	Seq       uint64    `json:"seq"`
	Kind      string    `json:"kind"`
	RequestID string    `json:"request_id,omitempty"`
	Stage     string    `json:"stage,omitempty"` // terminal stage of a request event
	Stages    stages    `json:"stages,omitzero"`
	// Modules holds the result of each compiled-in module other than the
	// built-ins, keyed by module ID, with the stage result values.
	Modules       map[string]string `json:"modules,omitempty"`
	Decision      string            `json:"decision,omitempty"`
	Status        int               `json:"status,omitempty"`
	Error         string            `json:"error,omitempty"`
	Method        string            `json:"method,omitempty"`
	Path          string            `json:"path,omitempty"`
	Truncated     bool              `json:"path_truncated,omitempty"` // Path or ForwardedPath was cut to MaxLoggedPath
	ForwardedPath string            `json:"forwarded_path,omitempty"` // set only when the forward rule changed the path
	Operation     string            `json:"operation,omitempty"`
	API           string            `json:"api,omitempty"`
	Subject       string            `json:"subject,omitempty"`
	Roles         []string          `json:"roles,omitempty"`
	IgnoredRoles  []string          `json:"ignored_roles,omitempty"`
	ClientAddress string            `json:"client_address,omitempty"`
	DurationMS    float64           `json:"duration_ms,omitempty"`
	// UpstreamMS is how long the upstream took, from sending the request to
	// its response headers (monotonic clock), on forwarding outcomes only.
	UpstreamMS float64 `json:"upstream_ms,omitempty"`
	Actor      string  `json:"actor,omitempty"`
	Session    string  `json:"session,omitempty"`
	Generation string  `json:"generation,omitempty"`
	Profile    string  `json:"profile,omitempty"`
	Upstream   string  `json:"upstream,omitempty"`
	// UpstreamAddress names the address dialled, on forwarding failures only.
	UpstreamAddress string `json:"upstream_address,omitempty"`
	// ResolvedDigest is the SHA-256 of the settings as resolved, on
	// gateway.started and gateway.reloaded.
	ResolvedDigest string `json:"settings_resolved_digest,omitempty"`
	Transition     string `json:"transition,omitempty"`
	Revision       int64  `json:"revision,omitempty"`
	Candidate      int64  `json:"candidate,omitempty"`
	// A provisional base's events name its revision, the confirmed revision
	// it returns to on rollback and its deadline.
	Provisional    int64     `json:"provisional,omitempty"`
	RollbackTarget int64     `json:"rollback_target,omitempty"`
	Deadline       time.Time `json:"deadline,omitzero"`
	// A temporary override's events name it, the control and target it
	// governs and its expiry time.
	Override  int64     `json:"override,omitempty"`
	Overrides []int64   `json:"overrides,omitempty"`
	Target    string    `json:"target,omitempty"`
	Expires   time.Time `json:"expires_at,omitzero"`
	Reason    string    `json:"reason,omitempty"`
	Lost      uint64    `json:"lost,omitempty"`
	File      string    `json:"file,omitempty"`   // audit file named by audit.* events
	Offset    int64     `json:"offset,omitempty"` // audit.recovered: start of a torn record, or end of a replaced file's synced ones
	// An evicted file's size, SHA-256 and the times of its first and last
	// records; an ingress summary's interval and counts per reason and per
	// client address.
	Bytes  int64  `json:"bytes,omitempty"`
	Digest string `json:"sha256,omitempty"`
	// Archived is an archived file's stored (compressed) size.
	Archived int64             `json:"archived_bytes,omitempty"`
	First    time.Time         `json:"first_record,omitzero"`
	Last     time.Time         `json:"last_record,omitzero"`
	Counts   map[string]uint64 `json:"counts,omitempty"`
	// Signature signs an audit.checkpoint's chain head (base64url).
	Signature    string         `json:"signature,omitempty"`
	Addresses    []AddressCount `json:"addresses,omitempty"`
	OldHighWater time.Time      `json:"old_high_water,omitzero"`
	NewHighWater time.Time      `json:"new_high_water,omitzero"`
	Ended        []string       `json:"ended_transitions,omitempty"`
	// Private replay context; neither the durable envelope nor the public Event
	// exposes these flags or retains the credential that led to the first.
	identityKnown bool
	preflight     bool
}

// SetIdentityKnown records whether the request's identity is known.
func (e *Event) SetIdentityKnown(known bool) { e.identityKnown = known }

// IdentityKnown reports whether the request's identity is known.
func (e *Event) IdentityKnown() bool { return e.identityKnown }

// SetPreflight records whether the request is a CORS preflight.
func (e *Event) SetPreflight(preflight bool) { e.preflight = preflight }

// Preflight reports whether the request is a CORS preflight, however it was
// answered.
func (e *Event) Preflight() bool { return e.preflight }

// Request stages in evaluation order. BODY covers framing, size, media type
// and JSON decoding; VALIDATION covers the header and body schemas.
const (
	StageIngress = iota
	StageCapture
	StageCanonical
	StageRoute
	StageAccess
	StageJWT
	StageRBAC
	StageRate
	StageBody
	StageValidation
	StageAudit
	StageBind
	StageForward
	stageCount
)

// stageNames returns the stages' durable labels, also the keys of the stage
// results in each record.
func stageNames() [stageCount]string {
	return [stageCount]string{
		"INGRESS", "CAPTURE", "CANONICAL", "ROUTE", "ACCESS", "JWT", "RBAC",
		"RATE", "BODY", "VALIDATION", "AUDIT", "BIND", "FORWARD",
	}
}

// StageName is the durable label of stage, one of the Stage constants.
func StageName(stage int) string { return stageNames()[stage] }

// StageNames returns a copy of the stage labels in evaluation order.
func StageNames() []string {
	names := stageNames()
	return names[:]
}

// Stage results. A stage without a result was not evaluated; a stage the
// operation does not require, such as authentication of a public operation,
// is not applicable.
const (
	StagePass          = "PASS"
	StageReject        = "REJECT"
	StageFail          = "FAIL"
	StageNotRun        = "NE"
	StageNotApplicable = "NA"
)

// stages holds the result of each stage when the event was generated. It is
// an array, so every event carries its own copy.
type stages [stageCount]string

// stagesSize holds the longest stage record (232 bytes, every stage REJECT),
// so encoding one never grows the buffer.
const stagesSize = 256

// MarshalJSON writes every stage in order with its result, a missing one as
// not run.
func (s stages) MarshalJSON() ([]byte, error) {
	return s.appendJSON(make([]byte, 0, stagesSize)), nil
}

// UnmarshalJSON reads the stage results MarshalJSON wrote; a stage absent
// from the object stays not run, and JSON null clears the set.
func (s *stages) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*s = stages{}
		return nil
	}
	var results map[string]string
	if err := json.Unmarshal(data, &results); err != nil {
		return err
	}
	*s = stages{}
	for i, name := range stageNames() {
		s[i] = results[name]
	}
	return nil
}

// appendJSON appends what MarshalJSON writes; the record encoder calls it
// directly, so no copy is made.
func (s stages) appendJSON(out []byte) []byte {
	out = append(out, '{')
	for i, name := range stageNames() {
		result := s[i]
		if result == "" {
			result = StageNotRun
		}
		if i > 0 {
			out = append(out, ',')
		}
		out = strconv.AppendQuote(out, name)
		out = append(out, ':')
		out = strconv.AppendQuote(out, result)
	}
	return append(out, '}')
}

// NewRequestID returns 16 random bytes as hex; the bytes stay on the stack,
// so the string is the only allocation.
func NewRequestID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}
