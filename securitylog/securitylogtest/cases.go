// The pack, header and scenario cases of the shared conformance list.

package securitylogtest

import (
	"strings"
	"time"
)

// Pack is a file to pack: its name, its content and the header comment
// that packing it writes.
type Pack struct {
	Name    string
	Content string
	Comment string
}

// Packed returns the packing case.
func Packed() Pack {
	return Pack{
		Name:    "orders-security-2026-12-20T09-15-04.123.log",
		Content: "{\"time\":\"2026-12-20T09:15:04.123456789Z\",\"kind\":\"first\"}\n{\"time\":\"2026-12-20T09:20:00Z\",\"kind\":\"last\"}\n",
		Comment: "first=2026-12-20T09:15:04.123456789Z last=2026-12-20T09:20:00Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=103",
	}
}

// Padded returns the pack case with 4096 zero bytes after its content, as
// a file zero-filled ahead of its writer leaves it; packing reads the same
// name, description and comment as Packed.
func Padded() Pack {
	p := Packed()
	p.Content += strings.Repeat("\x00", 4096)
	return p
}

// Header is a gzip header comment that a log reads. Accepted reports
// whether the log accepts it; First, Last, SHA256 and Bytes are what it
// reads, and Why says why a refused comment is refused.
type Header struct {
	Comment  string
	Accepted bool
	First    time.Time
	Last     time.Time
	SHA256   string
	Bytes    int64
	Why      string
}

// Headers returns the header-reading cases.
func Headers() []Header {
	return []Header{
		{
			Comment:  "first=2026-12-20T09:15:04.123456789Z last=2026-12-20T09:20:00Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=103",
			Accepted: true,
			First:    time.Date(2026, 12, 20, 9, 15, 4, 123456789, time.UTC),
			Last:     time.Date(2026, 12, 20, 9, 20, 0, 0, time.UTC),
			SHA256:   "635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1",
			Bytes:    103,
		},
		{
			Comment:  "bytes=103 sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 last=2026-12-20T09:20:00Z first=2026-12-20T09:15:04.123456789Z",
			Accepted: true,
			First:    time.Date(2026, 12, 20, 9, 15, 4, 123456789, time.UTC),
			Last:     time.Date(2026, 12, 20, 9, 20, 0, 0, time.UTC),
			SHA256:   "635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1",
			Bytes:    103,
		},
		{
			Comment:  "first=2026-12-20T09:15:04.123456789Z last=2026-12-20T09:20:00Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=103 note=kept",
			Accepted: true,
			First:    time.Date(2026, 12, 20, 9, 15, 4, 123456789, time.UTC),
			Last:     time.Date(2026, 12, 20, 9, 20, 0, 0, time.UTC),
			SHA256:   "635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1",
			Bytes:    103,
		},
		{
			Comment:  "first=0001-01-01T00:00:00Z last=0001-01-01T00:00:00Z sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 bytes=0",
			Accepted: true,
			First:    time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC),
			Last:     time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC),
			SHA256:   "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			Bytes:    0,
		},
		{
			Comment: "last=2026-12-20T09:20:00Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=103",
			Why:     "no first",
		},
		{
			Comment: "first=2026-12-20T09:15:04.123456789Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=103",
			Why:     "no last",
		},
		{
			Comment: "first=2026-12-20T09:15:04.123456789Z last=2026-12-20T09:20:00Z bytes=103",
			Why:     "no sha256",
		},
		{
			Comment: "first=2026-12-20T09:15:04.123456789Z last=2026-12-20T09:20:00Z sha256= bytes=103",
			Why:     "empty sha256",
		},
		{
			Comment: "first=2026-12-20T09:15:04.123456789Z last=2026-12-20T09:20:00Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1",
			Why:     "no bytes",
		},
		{
			Comment: "first=2026-12-20T09:15:04.123456789Z last=2026-12-20T09:20:00Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=-1",
			Why:     "negative bytes",
		},
		{
			Comment: "first=2026-12-20T09:15:04.123456789Z last=2026-12-20T09:20:00Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=ten",
			Why:     "bytes not a number",
		},
		{
			Comment: "first=yesterday last=2026-12-20T09:20:00Z sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=103",
			Why:     "first not a time",
		},
		{
			Comment: "first=2026-12-20T09:15:04.123456789Z last=2026-12-20 sha256=635af9190ea55002833e057dab0a0378993fa8e40994ee9ee0cef31d4acf04b1 bytes=103",
			Why:     "last not a time",
		},
		{
			Comment: "",
			Why:     "empty comment",
		},
	}
}

// Scenario is a behaviour that each log proves against its own writer: ID
// names its driver, and Rule states what the driver requires.
type Scenario struct {
	ID   string
	Rule string
}

// Scenarios returns the scenario cases.
func Scenarios() []Scenario {
	return []Scenario{
		{
			ID:   "evicted-before-unlink",
			Rule: "The oldest archived file is evicted. Its synced eviction record names the file's plain name, its stored size, the SHA-256 of its stored bytes, the first and last record times of its header, the reason archive_budget and the target archive, and the file is gone. An eviction whose record the closed log refuses leaves its file in place.",
		},
		{
			ID:   "full-disk-while-down",
			Rule: "A write fails with an I/O error, so the log is down. Opening the replacement active file fails for want of space while the eviction reserve exists. The log releases its general reserve, counts a space failure and refuses admissions. The archiver writes a synced eviction record through the eviction reserve into the replacement file, after the recovery record that names the replaced file, and removes the oldest file. Admission stays closed until the log writes the recovery record of the returned space. In the replacement file the record that names the replaced file comes first, then the eviction record, then the record of the returned space, then the first admission accepted after the failure.",
		},
		{
			ID:   "restart-at-eviction",
			Rule: "An eviction record waits while the writer cannot take it, and its wait ends. The record is withdrawn: it is never written and its file stays. The log closes. The log opens again on the same folders with an archive budget of 1 byte. The archiver evicts that file with exactly one eviction record naming it, and the file is gone.",
		},
		{
			ID:   "unreadable-file-kept",
			Rule: "The archive holds two packed files. The oldest, orders-security-2026-12-19T23-59-59.999.log.gz, holds bytes that are not gzip. The newer is the pack case, packed. The log opens with an archive budget of 1 byte. The archiver keeps the oldest file and evicts the newer one: exactly one eviction record names the newer file's plain name, and the newer file is gone. A file that the archiver cannot describe never stops the eviction of the other files.",
		},
		{
			ID:   "unreadable-file-counted",
			Rule: "The archive holds two packed files. The oldest, orders-security-2026-12-19T23-59-59.999.log.gz, holds 4096 bytes that are not gzip. The newer is the pack case, packed. The log opens with an archive budget of one byte more than the larger of the two files, so each file fits the budget alone and the two together exceed it. The archiver keeps the oldest file and counts its bytes against the budget, so it evicts the newer one: exactly one eviction record names the newer file's plain name, and the newer file is gone.",
		},
	}
}
