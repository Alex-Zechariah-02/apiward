// Parsing an audit file: one JSON record per line, broken lines allowed only where audit.recovered names them.

package gatewaytest

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// ParseAudit decodes the records of the audit file named file. The gateway
// may be appending while it is read, so an unterminated tail is a record
// still being written and is skipped. A record a crash cut short stays in the
// file, ended by the next start, which names its offset in an audit.recovered
// record; only such a line may fail to decode.
func ParseAudit(data []byte, file string) ([]map[string]any, error) {
	data = data[:bytes.LastIndexByte(data, '\n')+1]
	var events []map[string]any
	var broken []int
	recovered := map[int]bool{}
	for offset := 0; offset < len(data); {
		end := offset + bytes.IndexByte(data[offset:], '\n')
		line := data[offset:end]
		var ev map[string]any
		switch {
		case len(bytes.TrimSpace(line)) == 0:
		case json.Unmarshal(line, &ev) != nil:
			broken = append(broken, offset)
		default:
			kind, ok := ev["kind"].(string)
			if !ok || kind == "" {
				return nil, fmt.Errorf("audit record kind is missing or not a string: %q", line)
			}
			if kind == audit.KindRecovered && ev["file"] == file {
				// ev decodes numbers as float64, so the offset is decoded
				// integrally on its own: int() truncation could name another
				// record. A record leaves offset 0 out.
				var rec struct {
					Offset int64 `json:"offset"`
				}
				if err := json.Unmarshal(line, &rec); err != nil {
					return nil, fmt.Errorf("audit.recovered offset is not an integer: %w", err)
				}
				if rec.Offset < 0 || rec.Offset >= int64(len(data)) {
					return nil, fmt.Errorf("audit.recovered offset %d is not within %s", rec.Offset, file)
				}
				recovered[int(rec.Offset)] = true
			}
			if !LogOwn(kind) {
				events = append(events, ev)
			}
		}
		offset = end + 1
	}
	for _, at := range broken {
		if !recovered[at] {
			end := at + bytes.IndexByte(data[at:], '\n')
			return nil, fmt.Errorf("audit line is not one JSON record: %q", data[at:end])
		}
	}
	return events, nil
}
