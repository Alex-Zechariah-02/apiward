// The order of an eviction for disk pressure: readers let go of the log's
// files before the oldest one is deleted, not after.

package audit

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// A reader that moved on between the deletion and its release would keep the
// deleted file open, and the log would then evict a newer file for the space.
func TestPressureReleasesReadersBeforeDeleting(t *testing.T) {
	t.Parallel()
	for reason, want := range map[string]int{evictPressure: 1, evictArchive: 0} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			path, r := archivePass(t, Storage{})
			saveRotated(t, path+".1", []byte("{\"kind\":\"request.admitted\"}\n"))
			oldest := stored(t, path, r.dir, r.live)[0]
			released := 0
			if err := r.log.Snapshot(func(s Snapshot) error {
				t.Cleanup(s.OnPressure(func() {
					released++
					if !fileExists(oldest.Path()) {
						t.Error("the file was deleted before its readers were released")
					}
					if r.log.removal.TryLock() {
						r.log.removal.Unlock()
						t.Error("a new reader could open the file between the release and the deletion")
					}
				}))
				return s.Active.Close()
			}); err != nil {
				t.Fatal(err)
			}
			if err := r.evict(securitylog.Eviction{File: oldest, Reason: reason}); err != nil {
				t.Fatal(err)
			}
			if fileExists(oldest.Path()) || released != want {
				t.Fatalf("file present %t, released %d times; want it gone and %d", fileExists(oldest.Path()), released, want)
			}
		})
	}
}
