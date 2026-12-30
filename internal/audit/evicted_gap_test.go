// A file in the middle of a run that was evicted while the archive was away.

package audit

import (
	"crypto"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
)

func TestEvictionInTheMiddleOfARunVerifies(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		path := filepath.Join(t.TempDir(), "audit.log")
		archive := DefaultArchive(path)
		a := OpenAudit(path, Settings{MaxBytes: 4 << 10, MaxFiles: 3, WhenFull: FullEvict, Append: true, Storage: Storage{Archive: archive, Plain: true},
			Signer: func(message []byte) (string, []byte, error) { return "key", ed25519.Sign(private, message), nil }})
		commit := func(until func() bool) {
			for !until() {
				if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: NewRequestID()}); err != nil {
					t.Fatal(err)
				}
				synctest.Wait() // Windows renames no folder with an open file in it
			}
		}
		// One archived file, with a checkpoint in it.
		synctest.Sleep(2 * CheckpointInterval)
		commit(func() bool { state, _ := a.Archive(); return state.Bytes > 0 })
		if err := os.Rename(archive, archive+"-away"); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(archiveCheck)
		commit(func() bool { return a.Evictions() > 0 })
		if err := os.Rename(archive+"-away", archive); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(archiveCheck)
		if err := a.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		files, err := RotatedFiles(path, archive)
		if err != nil {
			t.Fatal(err)
		}
		var paths []string
		for _, f := range files {
			paths = append(paths, f.Path())
		}
		report, err := VerifyChain(append(paths, path), map[string]crypto.PublicKey{"key": private.Public()})
		if err != nil {
			t.Fatal(err)
		}
		if !report.Valid() {
			t.Errorf("the verification of an untouched log reports %v and misses %v", report.Problems, report.Missing)
		}
	})
}
