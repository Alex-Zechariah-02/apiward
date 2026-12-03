// The active folder's usage drops once the archiver moves its rotated files
// away, not only at the next rotation.

package audit

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestUsageDropsWhenFilesAreArchived(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 8, WhenFull: FullEvict, Storage: Storage{Archive: archive}})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("closing the log: %v", err)
		}
	})
	commitUntil(t, a, func() bool {
		files, err := RotatedFiles(path, archive)
		return err == nil && len(files) > 0 && files[0].Dir == archive
	})
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	deadline := time.After(5 * time.Second)
	for {
		live, err := RotatedFiles(path, "")
		if err != nil {
			t.Fatal(err)
		}
		var liveBytes int64
		for _, f := range live {
			liveBytes += f.Bytes
		}
		active, _, files, _ := a.Usage()
		used, _ := a.Budget()
		if files == int64(len(live))+1 && used == active+liveBytes {
			return
		}
		select {
		case <-poll.C:
		case <-deadline:
			t.Fatalf("usage reports %d files and %d bytes; the folder holds %d rotated files of %d bytes and an active file of %d", files, used, len(live), liveBytes, active)
		}
	}
}
