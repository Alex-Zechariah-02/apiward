// Independent security log fixtures with numbered and historical trailers.
package audittest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Active is the name of the active file of a Log.
const Active = "audit.log"

// KeyID names the key that signs the checkpoints of a Log.
const KeyID = "fixture-key"

// Key is that key. It never signs anything else.
func Key() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
}

// Log writes the files of a security log, record by record, as its format
// describes them. It shares no code with the gateway, so that a test of a reader
// never checks the gateway against itself. It writes schema 8 with a trailer for
// each batch, as the last writers of that version did, schema 9 and schema 10.
type Log struct {
	// Files are the rotated files, oldest first.
	Files []File
	// Signed adds a checkpoint to the first batch after a rotation.
	Signed bool
	// Seq is the number of the last record.
	Seq int64

	schema  int
	run     string
	runs    int
	batch   int64
	head    [sha256.Size]byte
	content []byte
	rotated string // the file that the next batch names
}

// File is one file of a Log.
type File struct {
	Name    string
	Content []byte
}

// Event is a record: its kind and its other members as JSON text, for example
// "request_id":"a".
type Event struct{ Kind, Members string }

// Span is where a Log has put something in its active file.
type Span struct{ Start, End int64 }

// NewLog starts a log with one run of schema.
func NewLog(schema int) *Log {
	l := &Log{}
	l.Run(schema)
	return l
}

// Run starts a new run in the same file and returns its ID.
func (l *Log) Run(schema int) string {
	l.runs++
	l.schema, l.batch, l.head, l.Seq = schema, 0, [sha256.Size]byte{}, 0
	l.run = fmt.Sprintf("%016x", l.runs)
	if schema >= 10 {
		l.run = fmt.Sprintf("%032x", l.runs)
	}
	return l.run
}

// Rotate ends the active file. The run goes on in a new one, whose first batch
// names the old one, whichever run writes it.
func (l *Log) Rotate() File {
	name := fmt.Sprintf("audit-2026-12-28T00-00-%02d.000.log", len(l.Files))
	l.Files = append(l.Files, File{name, l.content})
	l.content, l.rotated = nil, name
	return l.Files[len(l.Files)-1]
}

// Batch writes events and their trailer.
func (l *Log) Batch(events ...Event) Span {
	start := l.Size()
	at := l.Open(events...)
	count := bytes.Count(l.content[at.Start:], []byte("\n"))
	first := l.Seq - int64(count) + 1
	l.batch++
	sum := sha256.New()
	sum.Write(l.head[:])
	sum.Write(l.content[at.Start:])
	members := ""
	if l.schema >= 10 {
		fmt.Fprintf(sum, "apiward batch\n%s\n%d\n%d\n%d\n%d\n", l.run, l.batch, count, first, start)
		members = fmt.Sprintf(`"batch":%d,"records":%d,"first_seq":%d,"offset":%d,"previous_sha256":"%x",`, l.batch, count, first, start, l.head)
	}
	sum.Sum(l.head[:0])
	l.write(Event{"audit.chain", members + `"sha256":"` + hex.EncodeToString(l.head[:]) + `"`})
	return Span{start, l.Size()}
}

// Open writes events without a trailer, as a crash leaves them.
func (l *Log) Open(events ...Event) Span {
	start := l.Size()
	if l.rotated != "" {
		l.write(Event{"audit.rotated", `"file":"` + l.rotated + `"`})
		l.rotated = ""
		if l.Signed && l.head != [sha256.Size]byte{} {
			l.write(l.Checkpoint())
		}
	}
	for _, e := range events {
		l.write(e)
	}
	return Span{start, l.Size()}
}

// Raw writes text as it is.
func (l *Log) Raw(text string) Span {
	start := l.Size()
	l.content = append(l.content, text...)
	return Span{start, l.Size()}
}

func (l *Log) write(e Event) {
	l.Seq++
	run := ""
	if l.schema >= 10 {
		run = `"run":"` + l.run + `",`
	}
	members := ""
	if e.Members != "" {
		members = "," + e.Members
	}
	at := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC).Add(time.Duration(l.Seq) * time.Millisecond)
	l.content = fmt.Appendf(l.content, `{"schema":%d,%s"event_id":"%s-%d","time":"%s","seq":%d,"kind":"%s"%s}`+"\n",
		l.schema, run, l.run, l.Seq, at.Format(time.RFC3339Nano), l.Seq, e.Kind, members)
}

// Size is the length of the active file.
func (l *Log) Size() int64 { return int64(len(l.content)) }

// Content is that of the active file.
func (l *Log) Content() []byte { return bytes.Clone(l.content) }

// Cut takes the last n bytes of the active file away, as a crash does.
func (l *Log) Cut(n int) { l.content = l.content[:len(l.content)-n] }

// Checkpoint is the signed record of the head after the last batch.
func (l *Log) Checkpoint() Event {
	head := hex.EncodeToString(l.head[:])
	signature := ed25519.Sign(Key(), []byte("apiward audit checkpoint\n"+l.run+"\n"+head+"\n"))
	return Event{"audit.checkpoint", `"target":"` + KeyID + `","sha256":"` + head + `","signature":"` + base64.RawURLEncoding.EncodeToString(signature) + `"`}
}

// Save writes the files into a new folder and returns the path of the active one.
func (l *Log) Save(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range append(l.Files[:len(l.Files):len(l.Files)], File{Active, l.content}) {
		if err := os.WriteFile(filepath.Join(dir, f.Name), f.Content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, Active)
}

// Admitted, Forwarded, Unknown, Committed and Closed are the events that the
// readers of the log look for.
func Admitted(id string) Event { return Event{"request.admitted", `"request_id":"` + id + `"`} }

func Forwarded(id string) Event {
	return Event{"request.forwarded", `"request_id":"` + id + `","decision":"forwarded","status":200`}
}

func Unknown(id string) Event {
	return Event{"request.outcome_unknown", `"request_id":"` + id + `","decision":"unknown","reason":"unclean_stop"`}
}

func Committed(id string) Event {
	return Event{"transition.committed", `"transition":"` + id + `"`}
}

func Closed() Event { return Event{"audit.closed", ""} }

// Torn names the cut line at offset of file, as a start of schema 9 does.
func Torn(file string, offset int64) Event {
	return Event{"audit.recovered", `"file":"` + file + `","offset":` + strconv.FormatInt(offset, 10)}
}

// Replaced names the bytes of file from offset on that a replacement of schema 9 excludes.
func Replaced(reason, file string, offset int64) Event {
	return Event{"audit.recovered", `"reason":"` + reason + `","file":"` + file + `","offset":` + strconv.FormatInt(offset, 10)}
}

// Excluded names the bytes of file that a replacement of schema 10 excludes.
func Excluded(reason, file string, at Span) Event {
	return Event{"audit.recovered", fmt.Sprintf(`"reason":"%s","file":"%s","offset":%d,"end":%d,"kept":0`, reason, file, at.Start, at.End)}
}

// Part is one part of the summary id.
func Part(id string, part, parts int) Event {
	return Event{"audit.ingress_summary", fmt.Sprintf(`"summary_id":"%s","part":%d,"parts":%d`, id, part, parts)}
}
