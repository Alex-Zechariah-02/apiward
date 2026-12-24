// The identity assertion's signing key, created by install so a new
// deployment signs the identity it forwards from its first request.

package operator

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// createIdentityKey writes a new Ed25519 key as one PKCS #8 PEM block,
// readable only by its owner, at path unless a file is already there (an
// operator's own key is kept). It reports whether it wrote one; an empty
// path (signing turned off) writes nothing.
func createIdentityKey(path string) (created bool, err error) {
	if path == "" {
		return false, nil
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return false, err
	}
	// The key is written whole beside path and then placed there, so a
	// command killed while writing leaves no partial key that every later
	// command would refuse; a key already there is never replaced.
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".identity-*.tmp")
	if err != nil {
		return false, err
	}
	temporary := file.Name()
	defer func() {
		if rmErr := os.Remove(temporary); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			err = errors.Join(err, rmErr)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return false, errors.Join(err, file.Close())
	}
	if err := pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return false, errors.Join(err, file.Close())
	}
	if err := file.Sync(); err != nil {
		return false, errors.Join(err, file.Close())
	}
	if err := file.Close(); err != nil {
		return false, err
	}
	if err := filecheck.Place(temporary, path); err != nil {
		return false, err
	}
	return true, filecheck.SyncDir(dir)
}
