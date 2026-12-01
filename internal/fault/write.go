// WriteAudit's plain write-and-sync, shared by both builds.

package fault

import "os"

// writeAudit writes data at offset and makes it durable with sync.
func writeAudit(file *os.File, data []byte, offset int64, sync func(*os.File) error) error {
	if _, err := file.WriteAt(data, offset); err != nil {
		return err
	}
	return sync(file)
}
