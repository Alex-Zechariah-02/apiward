// Startup reads the last readable version before touching the log.
package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

type countedLog struct {
	*bytes.Reader
	read int
}

func (c *countedLog) ReadAt(p []byte, at int64) (int, error) {
	n, err := c.Reader.ReadAt(p, at)
	c.read += n
	return n, err
}
func (c *countedLog) End() (int64, error) { return c.Size(), nil }
func (c *countedLog) Close() error        { return nil }

func TestVersionTail(t *testing.T) {
	l := audittest.NewLog(10)
	l.Batch(audittest.Event{Kind: "request.admitted", Members: `"pad":"` + string(bytes.Repeat([]byte("x"), 50000)) + `"`}, audittest.Closed())
	l.Raw("bad\n{")
	file := &countedLog{Reader: bytes.NewReader(l.Content())}
	schema, err := lastSchema(file)
	if err != nil || schema != 10 || file.read > 4096 {
		t.Fatalf("schema %d in %d bytes: %v", schema, file.read, err)
	}
}

func TestLaterSchema(t *testing.T) {
	for _, where := range []string{"active", "live", "archive", "packed"} {
		t.Run(where, func(t *testing.T) {
			l := audittest.NewLog(10)
			l.Batch(audittest.Closed())
			l.Raw("\x00\x00")
			path := filepath.Join(t.TempDir(), "audit.log")
			s := Settings{MaxBytes: DefaultAuditBytes, MaxFiles: 4, Passive: true, Append: true}
			src := path
			if where != "active" {
				src = filepath.Join(filepath.Dir(path), l.Rotate().Name)
				if where != "live" {
					s.Archive = DefaultArchive(path)
					if err := os.MkdirAll(s.Archive, 0700); err != nil {
						t.Fatal(err)
					}
					src = filepath.Join(s.Archive, filepath.Base(src))
				}
			}
			data := l.Content()
			if where != "active" {
				data = l.Files[0].Content
			}
			if err := os.WriteFile(src, data, 0644); err != nil {
				t.Fatal(err)
			}
			if where == "packed" {
				if _, err := pack(t.Context(), src, s.Archive, unboundedArchive); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(src); err != nil {
					t.Fatal(err)
				}
				src += ".gz"
			}
			before := readBytes(t, src)
			info, err := os.Stat(src)
			if err != nil {
				t.Fatal(err)
			}
			a := OpenAudit(path, s)
			want := "security log " + path + " has schema 10, which this version cannot continue"
			if err := a.OpenErr(); err == nil || err.Error() != want {
				t.Fatalf("open: %v, want %s", err, want)
			}
			if err := a.Close(t.Context()); !errors.As(err, new(*SchemaError)) {
				t.Errorf("close: %v, want the same refusal", err)
			}
			after, err := os.Stat(src)
			if err != nil || info.Mode() != after.Mode() || !info.ModTime().Equal(after.ModTime()) || !bytes.Equal(before, readBytes(t, src)) {
				t.Fatalf("log changed: %v", err)
			}
			if where != "active" {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("active created")
				}
			}
		})
	}
}

// An active file without a readable record is an empty one, in both ways to open a log.
func TestUnreadableActiveVersion(t *testing.T) {
	t.Parallel()
	for _, owned := range []bool{false, true} {
		l := audittest.NewLog(10)
		l.Batch(audittest.Closed())
		l.Rotate()
		l.Raw("broken\n{\x00")
		path := l.Save(t)
		var a *AuditLog
		if owned {
			owner, err := securitylog.Own(path)
			if err != nil {
				t.Fatal(err)
			}
			a = OpenOwned(owner, Settings{})
		} else {
			a = OpenAudit(path, Settings{})
		}
		if !errors.As(a.OpenErr(), new(*SchemaError)) || !bytes.Equal(l.Content(), readBytes(t, path)) {
			t.Errorf("owned %t: %v", owned, a.OpenErr())
		}
		if err := a.Close(t.Context()); !errors.As(err, new(*SchemaError)) {
			t.Errorf("owned %t: closed with %v", owned, err)
		}
	}
}
