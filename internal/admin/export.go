// Security log CSV export.

package admin

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// column is one export column: its heading and the cell it writes for a row.
type column struct {
	name string
	cell func(v monitor.RequestView) string
}

// The names and order are fixed, because a spreadsheet or script reads the
// export by column; a new column is added last. Methods, paths, account IDs
// and roles come from clients, so they pass through safeCell.
func securityLogColumns() [19]column {
	return [19]column{
		{"time", func(v monitor.RequestView) string { return v.Time.UTC().Format(time.RFC3339Nano) }},
		{"request_id", func(v monitor.RequestView) string { return v.RequestID }},
		{"decision", func(v monitor.RequestView) string { return v.Decision }},
		{"status", func(v monitor.RequestView) string { return strconv.Itoa(v.Status) }},
		{"code", func(v monitor.RequestView) string { return optional(v.Code) }},
		{"stage", func(v monitor.RequestView) string { return v.Stage }},
		{"method", func(v monitor.RequestView) string { return safeCell(v.Method) }},
		{"path", func(v monitor.RequestView) string { return safeCell(v.Path) }},
		{"operation", func(v monitor.RequestView) string { return optional(v.Operation) }},
		{"api", func(v monitor.RequestView) string { return optional(v.API) }},
		{"subject", func(v monitor.RequestView) string { return safeCell(optional(v.Subject)) }},
		{"roles", func(v monitor.RequestView) string { return safeCell(strings.Join(v.Roles, " ")) }},
		{"client_address", func(v monitor.RequestView) string { return v.ClientAddress }},
		{"generation", func(v monitor.RequestView) string { return v.Generation }},
		{"duration_ms", func(v monitor.RequestView) string { return strconv.FormatFloat(v.DurationMS, 'f', -1, 64) }},
		{"path_truncated", func(v monitor.RequestView) string {
			if v.Truncated {
				return "true"
			}
			return ""
		}},
		{"checks", func(v monitor.RequestView) string {
			if v.Checks == nil {
				return ""
			}
			values := v.Checks.Values()
			return strings.Join(values[:], " ")
		}},
		{"version", func(v monitor.RequestView) string {
			if v.Version == nil {
				return ""
			}
			return strconv.FormatInt(*v.Version, 10)
		}},
		{"temporary_rules", func(v monitor.RequestView) string {
			ids := make([]string, len(v.TemporaryRules))
			for i, id := range v.TemporaryRules {
				ids[i] = strconv.FormatInt(id, 10)
			}
			return strings.Join(ids, " ")
		}},
	}
}

// writeLogCSV writes the rows as CSV, with coverage in headers. A
// client-chosen value a spreadsheet would read as a formula is prefixed with
// an apostrophe; the other columns are the gateway's own values or IDs an
// administrator wrote in the policy.
func writeLogCSV(w http.ResponseWriter, result monitor.Result, next *string, missing []string, complete bool) {
	header := w.Header()
	header.Set("Content-Type", "text/csv; charset=utf-8")
	header.Set("Content-Disposition", `attachment; filename="security-log.csv"`)
	header.Set("X-Security-Log-Complete", strconv.FormatBool(complete))
	header.Set("X-Security-Log-Files-Searched", strings.Join(result.Searched, ","))
	header.Set("X-Security-Log-Files-Missing", strings.Join(missing, ","))
	header.Set("X-Security-Log-Unreadable-Lines", strconv.Itoa(result.Unreadable))
	if next != nil {
		header.Set("X-Security-Log-Next", *next)
	}
	w.WriteHeader(http.StatusOK)
	out := csv.NewWriter(w)
	write := func(row []string) {
		// A failed write would leave a body the client cannot tell from a
		// complete export: the connection is aborted instead.
		if out.Write(row) != nil {
			panic(http.ErrAbortHandler)
		}
	}
	columns := securityLogColumns()
	row := make([]string, len(columns))
	for i, c := range columns {
		row[i] = c.name
	}
	write(row)
	for _, v := range result.Items {
		for i, c := range columns {
			row[i] = c.cell(v)
		}
		write(row)
	}
	out.Flush()
	if out.Error() != nil {
		panic(http.ErrAbortHandler)
	}
}

// optional is the text of value, empty when it is absent.
func optional(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// safeCell keeps a spreadsheet from running a client-chosen value as a formula.
func safeCell(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}
