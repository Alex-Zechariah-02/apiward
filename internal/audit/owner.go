// Exclusive log ownership: checked before every change of the log's files, and
// given back once the writer and the archiver have returned.

package audit

func (a *AuditLog) checkOwner() error {
	if a.owner == nil {
		return nil
	}
	return a.owner.Check()
}

// release gives the log's lock back; only once no worker can change its files.
func (a *AuditLog) release() error {
	if a.owner == nil {
		return nil
	}
	return a.owner.Close()
}
