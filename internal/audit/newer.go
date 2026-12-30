// A log that a newer version wrote is refused before anything in it changes: this
// version would append records that the newer one takes for damage.

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// SchemaError refuses the security log at Path, whose newest record has a Schema
// above EventSchema.
type SchemaError struct {
	Path   string
	Schema int
}

func (e *SchemaError) Error() string {
	return fmt.Sprintf("security log %s has schema %d, which this version cannot continue", e.Path, e.Schema)
}

// refuseNewer returns a SchemaError when the newest record of the log, whose
// rotated files can also be in the folder archive, has a schema that this
// version cannot continue. It only reads.
func (a *AuditLog) refuseNewer(archive string) error {
	schema, err := a.newestSchema(archive)
	if err != nil {
		return err
	}
	if schema > EventSchema {
		return &SchemaError{Path: a.path, Schema: schema}
	}
	return nil
}

// newestSchema is the schema of the newest readable record in the active file,
// else in the newest rotated file that has one, and 0 without any.
func (a *AuditLog) newestSchema(archive string) (schema int, err error) {
	file, _, err := filecheck.OpenRegular(a.path)
	if err == nil {
		schema, err = lastSchema(plainLog{file})
		if err != nil || schema > 0 {
			return schema, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	list := func(active string, archive folder) (Listing, error) {
		return listEnds(context.Background(), active, archive)
	}
	var found Listing
	open := &Opener{}
	if archive == "" {
		found, err = list(a.path, nil)
	} else {
		open.own = archiveOf(a.path, archive)
		found, err = listOwn(a.path, open.own, list)
	}
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, open.Close()) }()
	for _, f := range slices.Backward(found.Files) {
		// A file that cannot be read has no readable record. The start reports it
		// where it reads the history.
		schema := 0
		for _, form := range slices.Concat(found.Files, found.Copies) {
			if form.Plain() == f.Plain() {
				// One form can hold a record that another does not.
				schema = max(schema, open.schema(form))
			}
		}
		if schema > 0 {
			return schema, nil
		}
	}
	return 0, nil
}

// schema is lastSchema for the rotated file f, 0 when f cannot be read.
func (o *Opener) schema(f securitylog.File) int {
	file, err := o.Open(f)
	if err != nil {
		return 0
	}
	schema, err := lastSchema(file)
	if err != nil {
		return 0
	}
	return schema
}

// lastSchema reads only the version, since a future envelope may be unfamiliar.
// It closes file.
func lastSchema(file LogReader) (schema int, err error) {
	defer func() { err = errors.Join(err, file.Close()) }()
	end, err := file.End()
	if err != nil {
		return 0, err
	}
	// A trailer normally fits in the first tail block. Keep the position of
	// the next newline so a split record needs at most one extra read.
	var block [4096]byte
	stop := end
	for end > 0 {
		base := max(0, end-int64(len(block)))
		data := block[:end-base]
		if err := readAt(file, data, base); err != nil {
			return 0, err
		}
		for {
			i := bytes.LastIndexByte(data, '\n')
			if i < 0 && base > 0 {
				break
			}
			start := base + int64(i+1)
			if n := stop - start; n > 0 && n < MaxRecordBytes {
				text := data[i+1:]
				if int64(len(text)) < n {
					text = make([]byte, n)
					if err := readAt(file, text, start); err != nil {
						return 0, err
					}
				}
				if schema, found := schemaOf(text); found {
					return schema, nil
				}
			}
			if i < 0 {
				break
			}
			stop = start - 1
			data = data[:i]
		}
		end = base
	}
	return 0, nil
}

// schemaOf reads the version of the record text. found is false when it holds none.
func schemaOf(text []byte) (schema int, found bool) {
	var version struct {
		Schema *int `json:"schema"`
	}
	if err := json.Unmarshal(text, &version); err != nil || version.Schema == nil {
		return 0, false
	}
	return *version.Schema, true
}
