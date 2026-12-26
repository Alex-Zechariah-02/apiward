// The SHA-256 of a stored log file, to prove a copy before its original goes.

package securitylog

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// Sum reads the regular file name in root once and returns the SHA-256, in
// hex, of its bytes, or with unpack of what the gzip file holds. More than
// limit bytes is an error, and so is a damaged gzip file.
func Sum(root *os.Root, name string, unpack bool, limit int64) (sum string, err error) {
	file, _, err := filecheck.OpenIn(root, name)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	content := io.Reader(file)
	if unpack {
		content, err = gzip.NewReader(file)
		if err != nil {
			return "", err
		}
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(content, limit+1))
	if err != nil {
		return "", err
	}
	if n > limit {
		return "", fmt.Errorf("%s: %w than %d bytes", name, filecheck.ErrTooLarge, limit)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
