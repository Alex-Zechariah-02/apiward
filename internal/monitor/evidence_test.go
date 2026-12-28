// Security logs in every state that their format knows, each with what its rules say
// that a reader may conclude.

package monitor

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

// evidence is a log and what the rules of its format say about it. Each letter is
// the ID of a request, or how it starts, and of the transition that the batch of its
// outcome commits.
type evidence struct {
	log   func(t *testing.T) string // writes the log and returns the active file
	shown string                    // the outcomes in whole batches, newest first
	// broken are those of shown that come after a break of their run. A search shows
	// them, and nobody draws a conclusion from them.
	broken string
	void   string // the outcomes that do not count
	// unknown are the admissions that the next start gives an unknown outcome.
	unknown string
	partial bool // the log does not hold all that it should
	part    bool // yet a verification takes its files for a part of a log
	signed  bool
	window  time.Duration // of the start, an hour when it is 0
	// The records that a verification reports without a verdict.
	unchained, excluded int
	moves               map[string]string // the transitions of a log that the gateway wrote
}

func outcome(id string) []audittest.Event {
	return []audittest.Event{audittest.Forwarded(id), audittest.Committed(id)}
}

// admit writes a batch that admits each letter of admitted, and one with the outcome
// of each letter of settled.
func admit(l *audittest.Log, admitted, settled string) {
	var events []audittest.Event
	for _, id := range admitted {
		events = append(events, audittest.Admitted(string(id)))
	}
	if l.Signed {
		events = append(events, l.Checkpoint())
	}
	l.Batch(events...)
	for _, id := range settled {
		l.Batch(outcome(string(id))...)
	}
}

// replaced writes a log whose file was replaced for reason after the outcome of a:
// that of b is in the range that the recovery names.
func replaced(reason string) func(t *testing.T) string {
	return func(t *testing.T) string {
		l := audittest.NewLog(audit.EventSchema)
		admit(l, "ab", "a")
		suspect := l.Batch(outcome("b")...)
		old := l.Rotate()
		l.Run(audit.EventSchema)
		l.Batch(audittest.Event{Kind: audit.KindLoss, Members: `"lost":2`}, audittest.Replaced(reason, old.Name, suspect.Start))
		admit(l, "c", "c")
		return l.Save(t)
	}
}

func evidences() map[string]evidence {
	const schema = audit.EventSchema
	// plain is a log of one file that write goes on with after the outcome of a, of a and b.
	plain := func(schema int, write func(l *audittest.Log)) func(t *testing.T) string {
		return func(t *testing.T) string {
			l := audittest.NewLog(schema)
			admit(l, "ab", "a")
			write(l)
			return l.Save(t)
		}
	}
	return map[string]evidence{
		"clean stop": {shown: "dcba", log: plain(schema, func(l *audittest.Log) {
			l.Batch(outcome("b")...)
			admit(l, "cd", "")
			l.Batch(append(outcome("c"), outcome("d")...)...)
			l.Batch(audittest.Closed())
		})},
		"no stop": {shown: "a", unknown: "b", log: plain(schema, func(*audittest.Log) {})},
		"closing record without its trailer": {shown: "a", unknown: "b", unchained: 1, log: plain(schema, func(l *audittest.Log) {
			l.Open(audittest.Closed())
		})},
		"cut line": {shown: "a", void: "b", unknown: "b", unchained: 2, log: plain(schema, func(l *audittest.Log) {
			l.Open(outcome("b")...)
			l.Cut(9)
		})},
		"cut batch": {shown: "a", void: "b", unknown: "b", unchained: 2, log: plain(schema, func(l *audittest.Log) {
			l.Open(outcome("b")...)
		})},
		"repaired line": {shown: "ca", void: "b", unknown: "b", unchained: 2, log: plain(schema, func(l *audittest.Log) {
			l.Open(audittest.Forwarded("b"))
			torn := l.Open(audittest.Committed("b"))
			l.Cut(9)
			l.Raw("\n")
			l.Run(schema)
			l.Batch(audittest.Torn(audittest.Active, torn.Start))
			admit(l, "c", "c")
		})},
		"corrupt batch in the middle": {shown: "dca", broken: "c", void: "b", unknown: "e", partial: true, log: func(t *testing.T) string {
			l := audittest.NewLog(schema)
			admit(l, "abc", "abc")
			l.Run(schema)
			admit(l, "de", "d")
			path := l.Save(t)
			content := bytes.Replace(l.Content(), []byte(`"b","decision":"forwarded"`), []byte(`"b","decision":"forwardee"`), 1)
			if bytes.Equal(content, l.Content()) {
				t.Fatal("the log holds no outcome of b")
			}
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}},
		"failed sync": {shown: "ca", void: "b", unknown: "b", excluded: 3, log: replaced("sync_failed")},
		"failed sync, written by the gateway": {shown: "a", void: "v", unknown: "b", excluded: 2, moves: map[string]string{"a": "kept", "v": "voided"},
			log: func(t *testing.T) string { return audittest.Open(t, "recovered-replaced") }},
		"failed rotation": {shown: "ca", void: "b", unknown: "b", excluded: 3, log: replaced("rotation_failed")},
		"no space":        {shown: "cba", log: replaced("storage_space")},
		"several runs": {shown: "cba", void: "x", unknown: "d", unchained: 2, log: plain(schema, func(l *audittest.Log) {
			l.Open(outcome("x")...)
			l.Run(schema)
			l.Batch(append(outcome("b"), audittest.Closed())...)
			l.Run(schema)
			admit(l, "cd", "c")
		})},
		"historical lines": {shown: "a", unknown: "b", unchained: 4, log: func(t *testing.T) string {
			l := audittest.NewLog(schema - 1)
			l.Open(append([]audittest.Event{audittest.Admitted("a"), audittest.Admitted("b")}, outcome("a")...)...)
			return l.Save(t)
		}},
		"historical damaged line": {shown: "ca", unknown: "d", partial: true, unchained: 8, log: func(t *testing.T) string {
			l := audittest.NewLog(schema - 1)
			l.Open(append([]audittest.Event{audittest.Admitted("a"), audittest.Admitted("b")}, outcome("a")...)...)
			l.Raw("damaged\n")
			l.Open(append([]audittest.Event{audittest.Admitted("c"), audittest.Admitted("d")}, outcome("c")...)...)
			return l.Save(t)
		}},
		"historical batches": {shown: "a", void: "b", unknown: "b", unchained: 0, log: plain(schema-1, func(*audittest.Log) {})},
		"numbered run": {shown: "ca", unknown: "bd", log: plain(audit.ReadSchema, func(l *audittest.Log) {
			l.Run(schema)
			admit(l, "cd", "c")
		})},
		"later version": {shown: "ca", void: "x", unknown: "d", partial: true, log: plain(schema, func(l *audittest.Log) {
			l.Run(audit.ReadSchema + 1)
			l.Batch(outcome("x")...)
			l.Run(schema)
			admit(l, "cd", "c")
		})},
		// The window of the start ends in the files that are left: what is older settles nothing.
		"start inside a run": {shown: "c", void: "a", unknown: "d", signed: true, window: time.Millisecond, log: func(t *testing.T) string {
			l := audittest.NewLog(schema)
			l.Signed = true
			admit(l, "ab", "ab")
			gone := l.Rotate()
			admit(l, "c", "c")
			l.Rotate()
			admit(l, "d", "")
			path := l.Save(t)
			lose(t, path, gone.Name)
			if err := os.WriteFile(filepath.Join(filepath.Dir(path), gone.Name+".evicted"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}},
		"missing file in the middle": {shown: "ca", void: "b", unknown: "d", partial: true, signed: true, log: func(t *testing.T) string {
			l := audittest.NewLog(schema)
			l.Signed = true
			admit(l, "ab", "a")
			l.Rotate()
			l.Batch(outcome("b")...)
			gone := l.Rotate()
			l.Batch(append(outcome("c"), audittest.Admitted("d"))...)
			path := l.Save(t)
			lose(t, path, gone.Name)
			return path
		}},
		"batch missing before a rotation": {shown: "ca", broken: "c", void: "b", partial: true, log: func(t *testing.T) string {
			l := audittest.NewLog(schema)
			admit(l, "ab", "a")
			last := l.Batch(outcome("b")...)
			l.Rotate()
			admit(l, "c", "c")
			l.Files[0].Content = l.Files[0].Content[:last.Start]
			return l.Save(t)
		}},
		"open batch before a rotation": {shown: "ca", broken: "c", void: "b", partial: true, unchained: 2, log: func(t *testing.T) string {
			l := audittest.NewLog(schema)
			admit(l, "ab", "a")
			l.Open(outcome("b")...)
			l.Rotate()
			admit(l, "c", "c")
			return l.Save(t)
		}},
		"recovery that names its own file": {void: "a", partial: true, excluded: 6, log: func(t *testing.T) string {
			l := audittest.NewLog(schema)
			l.Batch(audittest.Replaced("rotation_failed", audittest.Active, 0))
			admit(l, "ab", "a")
			return l.Save(t)
		}},
		"replaced file gone": {shown: "c", void: "ab", partial: true, part: true, log: func(t *testing.T) string {
			path := replaced("sync_failed")(t)
			listed, err := audit.ListFiles(path, "")
			if err != nil {
				t.Fatal(err)
			}
			lose(t, path, listed.Files[0].Name)
			return path
		}},
		"contradicting exclusions": {shown: "a", void: "bc", partial: true, excluded: 6, log: func(t *testing.T) string {
			l := audittest.NewLog(schema)
			admit(l, "abc", "a")
			b, c := l.Batch(outcome("b")...), l.Batch(outcome("c")...)
			old := l.Rotate()
			l.Run(schema)
			l.Batch(audittest.Replaced("sync_failed", old.Name, b.Start))
			l.Batch(audittest.Replaced("sync_failed", old.Name, c.Start))
			return l.Save(t)
		}},
		"plain and packed copy": {shown: "ca", unknown: "bd", log: func(t *testing.T) string {
			l := audittest.NewLog(schema)
			admit(l, "ab", "a")
			old := l.Rotate()
			admit(l, "cd", "c")
			path := l.Save(t)
			pack(t, filepath.Join(filepath.Dir(path), old.Name))
			return path
		}},
	}
}

func lose(t *testing.T, active, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(filepath.Dir(active), name)); err != nil {
		t.Fatal(err)
	}
}
