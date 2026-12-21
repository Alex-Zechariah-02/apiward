// Package securitylogtest holds the conformance cases that both security
// logs run: APIWard's audit log and Fetch's guard log read every case from
// here, so one copy of the list exists. The securitylog package runs the
// rule cases against its own functions, and each log runs the scenarios
// against its own writer. Each function returns a new copy of its cases.
package securitylogtest

import "time"

// Active is the active file name that every case uses.
const Active = "orders-security.log"

// Name is a rotated name: the file rotated at At is called Name.
type Name struct {
	At   time.Time
	Name string
}

// Names returns the rotated-name cases.
func Names() []Name {
	return []Name{
		{At: time.Date(2026, 12, 20, 9, 15, 4, 123000000, time.UTC), Name: "orders-security-2026-12-20T09-15-04.123.log"},
		{At: time.Date(2026, 12, 20, 17, 15, 4, 123000000, time.FixedZone("", (8*60+0)*60)), Name: "orders-security-2026-12-20T09-15-04.123.log"},
		{At: time.Date(2026, 12, 20, 9, 15, 4, 123987654, time.UTC), Name: "orders-security-2026-12-20T09-15-04.123.log"},
		{At: time.Date(2026, 12, 20, 9, 15, 4, 0, time.UTC), Name: "orders-security-2026-12-20T09-15-04.000.log"},
	}
}

// Parsed is a file name read as a rotated file of Active. Rotated reports
// whether it is one; Time, Number and Packed are what the name holds.
type Parsed struct {
	Name    string
	Rotated bool
	Time    time.Time
	Number  int
	Packed  bool
}

// ParsedNames returns the name-reading cases.
func ParsedNames() []Parsed {
	return []Parsed{
		{Name: "orders-security-2026-12-20T09-15-04.123.log", Rotated: true, Time: time.Date(2026, 12, 20, 9, 15, 4, 123000000, time.UTC)},
		{Name: "orders-security-2026-12-20T09-15-04.123.log.gz", Rotated: true, Time: time.Date(2026, 12, 20, 9, 15, 4, 123000000, time.UTC), Packed: true},
		{Name: "orders-security.log.1", Rotated: true, Number: 1},
		{Name: "orders-security.log.12.gz", Rotated: true, Number: 12, Packed: true},
		{Name: "orders-security.log"},
		{Name: "orders-security.log.0"},
		{Name: "orders-security.log.01"},
		{Name: "orders-security.log.-1"},
		{Name: "orders-security.log.1a"},
		{Name: "orders-security-2026-12-20T09-15-04.log"},
		{Name: "orders-security-2026-12-20T09:15:04.123.log"},
		{Name: "orders-security-2026-12-20T09-15-04.123.txt"},
		{Name: "other-2026-12-20T09-15-04.123.log"},
		{Name: "orders-security-2026-12-20T09-15-04.123.log.evicted"},
		{Name: "orders-security-2026-12-20T09-15-04.123.log.gz.tmp"},
		{Name: "orders-security.reserve"},
	}
}

// Listing is a folder's files and the rotated ones each log lists, oldest
// first. Earlier versions numbered files the other way: APIWard appended a
// rising number, so .1 is its oldest (LowFirst); Fetch shifted files up, so
// .1 is its newest (HighFirst).
type Listing struct {
	Files     []string
	LowFirst  []string
	HighFirst []string
}

// Listed returns the listing case.
func Listed() Listing {
	return Listing{
		Files: []string{
			"orders-security-2026-12-20T09-15-04.123.log",
			"orders-security.log.2",
			"orders-security-2026-12-20T09-15-04.123.log.gz",
			"orders-security.log.1",
			"orders-security-2026-12-19T23-59-59.999.log.gz",
			"orders-security.log.3",
			"orders-security.reserve",
		},
		LowFirst: []string{
			"orders-security.log.1",
			"orders-security.log.2",
			"orders-security.log.3",
			"orders-security-2026-12-19T23-59-59.999.log.gz",
			"orders-security-2026-12-20T09-15-04.123.log",
		},
		HighFirst: []string{
			"orders-security.log.3",
			"orders-security.log.2",
			"orders-security.log.1",
			"orders-security-2026-12-19T23-59-59.999.log.gz",
			"orders-security-2026-12-20T09-15-04.123.log",
		},
	}
}
