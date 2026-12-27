// The kinds of lifecycle failure of a gateway, for a host program to tell apart.

package gateway

import "errors"

// Kinds of lifecycle failure. Every error returned while loading, opening,
// starting or stopping a gateway matches exactly one of them with errors.Is;
// its text is the underlying error's, unchanged.
var (
	ErrConfig     = errors.New("configuration invalid")
	ErrLocked     = errors.New("deployment held by another process")
	ErrStorage    = errors.New("database or audit log unusable")
	ErrListen     = errors.New("listener unavailable")
	ErrStarted    = errors.New("already started")
	ErrStopped    = errors.New("stopped")
	ErrIncomplete = errors.New("stop incomplete")
)

// classified is an error with its kind; its text is the error's own.
type classified struct{ kind, err error }

func (c classified) Error() string   { return c.err.Error() }
func (c classified) Unwrap() []error { return []error{c.kind, c.err} }

// classify gives err its kind, unless err already has one: the first
// classification, closest to the cause, is kept.
func classify(kind, err error) error {
	if _, done := errors.AsType[classified](err); done {
		return err
	}
	return classified{kind: kind, err: err}
}
