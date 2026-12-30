// Exclusive log ownership: checked before every change of the log's files, and
// given back once the writer and the archiver have returned.

package audit

import "fmt"

// errIdentity refuses a change while the log's folder or lock file is not the one that
// it took: held.go keeps the records until it is.
var errIdentity = fmt.Errorf("%w: its folder or lock changed", errAuditFailed)

func (a *AuditLog) checkOwner() error {
	if a.owner == nil {
		return nil
	}
	if err := a.owner.Check(); err != nil {
		return fmt.Errorf("%w: %w", errIdentity, err)
	}
	return nil
}

// release gives the log's lock back; only once no worker can change its files.
func (a *AuditLog) release() error {
	if a.owner == nil {
		return nil
	}
	return a.owner.Close()
}
