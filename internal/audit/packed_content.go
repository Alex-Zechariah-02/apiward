// Compressed audit reads check the gzip stream against its size and digest.

package audit

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// readPacked separates damaged content from errors opening or closing the file.
func readPacked(path string, read func(io.Reader) error) (damage, err error) {
	file, _, err := filecheck.OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return unpack(file, read)
}

// unpack is readPacked for the open file.
func unpack(file *os.File, read func(io.Reader) error) (damage, err error) {
	zr, err := gzip.NewReader(file)
	if err != nil {
		return err, nil
	}
	defer func() { err = errors.Join(err, zr.Close()) }()
	header, err := readPackedHeader(filepath.Base(file.Name()), zr)
	if err != nil {
		return err, nil
	}
	sum := sha256.New()
	input := &io.LimitedReader{R: io.TeeReader(zr, sum), N: header.Bytes + 1}
	if err := read(input); err != nil {
		return fmt.Errorf("the compressed file is damaged: %w", err), nil
	}
	if input.N != 1 || hex.EncodeToString(sum.Sum(nil)) != header.Digest {
		return errors.New("the content does not match the SHA-256 or size in its header"), nil
	}
	return nil, nil
}
