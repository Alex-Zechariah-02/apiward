// The names of the crash points of a transition, shared by the gateway code
// that places them and the tests that choose one.

package fault

// The crash points of one transition, in the order they are reached. A
// transition with crash points of its own puts its stage and a hyphen before
// the name, as in "confirm-before-commit".
const (
	BeforeCommit  = "before-commit"
	CommitPartway = "commit-partway"
	AfterCommit   = "after-commit"
	AfterSwap     = "after-swap"
	AfterReceipt  = "after-receipt"
	AfterOutcome  = "after-outcome"
)

// Timeout is the stage of a transition that ends a provisional base at its deadline.
const Timeout = "timeout"
