// Search cursors: their encoding for the Admin API and the bounds a decoded
// one must meet before a search reads files with it.

package monitor

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func EncodeCursor(c Cursor) string {
	data, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

const (
	maxCursor = 512
	maxFirst  = 128
)

func DecodeCursor(text string) *Cursor {
	// A cursor (file name, record ID, offset) is under 200 bytes; a larger
	// one is refused before it is decoded.
	if len(text) > base64.RawURLEncoding.EncodedLen(maxCursor) {
		return nil
	}
	data, err := base64.RawURLEncoding.DecodeString(text)
	var c Cursor
	// The checks below keep the file a bare name, so a cursor cannot point outside the directory.
	if err != nil || policy.DecodeStrict(data, &c) != nil {
		return nil
	}
	if c.File == "" || filepath.Base(c.File) != c.File || strings.ContainsAny(c.File, `/\`) || c.Offset < -1 || len(c.First) > maxFirst {
		return nil
	}
	return &c
}
