// WriteAudit's plain write-and-sync, shared by both builds, and the exit
// status of a triggered fault point.

package fault

import "os"

// ExitCode is the status a faultinject build exits with at a triggered
// fault point, so a test can tell the injected crash from any other exit.
const ExitCode = 86

// writeAudit writes data at offset and makes it durable with sync.
func writeAudit(file *os.File, data []byte, offset int64, sync func(*os.File) error) error {
	if _, err := file.WriteAt(data, offset); err != nil {
		return err
	}
	return sync(file)
}
