// Randomised state test of the drain: producers, their records and counts, a held
// or failing signature, a failing close, callers with short waits, a second owner
// and the passing of the bound, in any order, against an independent model.

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
	"pgregory.net/rapid"
)

// drainModel is what the test knows of the log without reading it.
type drainModel struct {
	log       *AuditLog
	producers int
	began     bool
	by        time.Time
	idleAt    time.Time // when the last producer had returned, with the drain begun
	owed      []string  // the accepted records, in order
	counted   uint64
	late      map[string]uint64 // the records after the last producer and before the end
	unsigned  bool              // the last signature fails
	unclosed  bool              // the close of the file fails
	held      chan struct{}     // open while the signature waits, nil before
}

var (
	errNoKey   = errors.New("test: no signature")
	errNoClose = errors.New("test: no close")
)

// settle notes the moment the last producer returned, once everything that
// follows from it has happened.
func (m *drainModel) settle() {
	if m.began && m.producers == 0 && m.idleAt.IsZero() {
		m.idleAt = time.Now()
	}
	synctest.Wait()
}

// submit hands one record over. It is accepted while somebody may still submit,
// and otherwise the result must name it, unless that is fixed already.
func (m *drainModel) submit(kind string, hand func()) (accepted bool) {
	ended := m.done()
	hand()
	if m.idleAt.IsZero() {
		return true
	}
	if !ended {
		m.late[kind]++
	}
	return false
}

func (m *drainModel) sign([]byte) (string, []byte, error) {
	if m.held != nil {
		<-m.held
	}
	if m.unsigned {
		return "", nil, errNoKey
	}
	return "key", []byte("signature"), nil
}

func (m *drainModel) close(file *os.File) error {
	if m.unclosed {
		return errors.Join(file.Close(), errNoClose)
	}
	return file.Close()
}

func (m *drainModel) actions(path string) map[string]func(*rapid.T) {
	a := m.log
	return map[string]func(*rapid.T){
		"register": func(t *rapid.T) {
			if a.Register() == m.began {
				t.Fatalf("a producer registered: %t, with the drain begun: %t", !m.began, m.began)
			}
			if !m.began {
				m.producers++
			}
		},
		"release": func(t *rapid.T) {
			if m.producers == 0 {
				t.Skip("no producer")
			}
			m.producers--
			a.Release()
			m.settle()
		},
		"record": func(*rapid.T) {
			id := fmt.Sprintf("r-%d", len(m.owed))
			if m.submit(RequestForwarded, func() { a.Record(Event{Kind: RequestForwarded, RequestID: id}) }) {
				m.owed = append(m.owed, id)
			}
		},
		"summarise": func(*rapid.T) {
			if m.submit(summaryKind, func() { a.Summarise("overloaded", "192.0.2.1") }) {
				m.counted++
			}
		},
		"drain": func(*rapid.T) {
			by := time.Now().Add(AuditDrainWait)
			a.Drain(by)
			if !m.began {
				m.began, m.by = true, by
			}
			m.settle()
		},
		"call": func(t *rapid.T) {
			if !m.began {
				t.Skip("no drain")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Duration(rapid.IntRange(0, 3).Draw(t, "wait"))*AuditDrainWait/100)
			defer cancel()
			var incomplete *Incomplete
			if err := a.Close(ctx); err != nil && !errors.As(err, &incomplete) {
				t.Fatalf("a caller got %v", err)
			}
			if incomplete != nil && incomplete.Producers != uint64(m.producers) {
				t.Fatalf("%d producers reported, want %d", incomplete.Producers, m.producers)
			}
		},
		"to the bound": func(t *rapid.T) {
			if !m.began || !time.Now().Before(m.by) {
				t.Skip("no bound ahead")
			}
			synctest.Sleep(time.Until(m.by) - time.Duration(rapid.IntRange(0, 1).Draw(t, "before")))
		},
		"compete": func(t *rapid.T) {
			synctest.Wait()
			other, err := securitylog.Own(path)
			if ended := m.began && m.done(); ended != (err == nil) {
				t.Fatalf("a second owner: %v, with the drain ended: %t", err, ended)
			}
			if err == nil {
				if err := other.Close(); err != nil {
					t.Fatal(err)
				}
			}
		},
	}
}

func (m *drainModel) done() bool {
	select {
	case <-m.log.drain.ended:
		return true
	default:
		return false
	}
}

func TestDrainMachine(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	for range 100 { // the checks of a normal run are few, and a sequence is short
		rapid.Check(t, func(t *rapid.T) {
			dir, err := os.MkdirTemp(parent, "drain")
			if err != nil {
				t.Fatal(err)
			}
			rapid.SyncTest(t, func(t *rapid.T) { driveDrain(t, filepath.Join(dir, "audit.log")) })
		})
	}
}

func driveDrain(t *rapid.T, path string) {
	m := &drainModel{late: map[string]uint64{}, unsigned: rapid.Bool().Draw(t, "unsigned"), unclosed: rapid.Bool().Draw(t, "unclosed")}
	settings := Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true, Signer: m.sign}
	m.log = newLog(path, settings)
	m.log.closer = m.close
	m.log.start(settings, nil)
	synctest.Wait()
	if rapid.Bool().Draw(t, "held") {
		m.held = make(chan struct{})
	}
	t.Repeat(m.actions(path))

	// Everything still open ends now, and with it the drain.
	if !m.began {
		m.began, m.by = true, time.Now().Add(AuditDrainWait)
		m.log.Drain(m.by)
	}
	for ; m.producers > 0; m.producers-- {
		m.log.Release()
	}
	m.settle()
	end := m.idleAt
	if m.held != nil {
		close(m.held)
		end = time.Now()
	}
	<-m.log.drain.ended
	m.judge(t, path, end.Before(m.by))
}

// judge compares the file and the result with the model.
func (m *drainModel) judge(t *rapid.T, path string, inTime bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	var counted uint64
	closed := false
	for line := range bytes.Lines(data) {
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		switch e.Kind {
		case RequestForwarded:
			ids = append(ids, e.RequestID)
		case summaryKind:
			counted += e.Counts["overloaded"]
		case KindClosed:
			closed = true
		}
	}
	// Only a held signature leaves time for a late record, so each one comes before
	// the closing write.
	if closed != (inTime && !m.unsigned && len(m.late) == 0) {
		t.Errorf("audit.closed %t, with a failed signature %t, late records %v and in time %t", closed, m.unsigned, m.late, inTime)
	}
	if !slices.Equal(ids, m.owed) || counted != m.counted {
		t.Errorf("records %v and %d counted, want each accepted one once: %v and %d", ids, counted, m.owed, m.counted)
	}
	result := m.log.Ended()
	if result == nil && (m.unsigned || m.unclosed || len(m.late) > 0 || !inTime) {
		t.Errorf("a clean result with a failed signature %t, a failed close %t, late records %v, in time %t", m.unsigned, m.unclosed, m.late, inTime)
	}
	if result != nil && !m.unsigned && !m.unclosed && len(m.late) == 0 && inTime {
		t.Errorf("nothing was left open: %v", result)
	}
	if again := m.log.Ended(); !errors.Is(again, result) {
		t.Errorf("the result changed from %v to %v", result, again)
	}
}
