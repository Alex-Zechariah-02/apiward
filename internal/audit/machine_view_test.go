// What the folders of the state machine tests hold, read without the package:
// each file of a log by its plain name, with every place that has it.

package audit

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"pgregory.net/rapid"
)

// line is what the machines read of one record.
type line struct {
	ID        string    `json:"event_id"`
	Seq       uint64    `json:"seq"`
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	RequestID string    `json:"request_id"`
	File      string    `json:"file"`
	Offset    int64     `json:"offset"`
	Reason    string    `json:"reason"`
	Lost      uint64    `json:"lost"`
	Bytes     int64     `json:"bytes"`
	Target    string    `json:"target"`
	First     time.Time `json:"first_record"`
	Last      time.Time `json:"last_record"`
	start     int64
}

func (l line) key() string { return l.Kind + " " + l.RequestID }

// The places other than a disk that can hold a file.
const (
	placeActive = "active"
	placeVault  = "vault" // where the operator moved it
)

// text is one file of a log: its content, and its size in each place.
type text struct {
	data   []byte
	lines  []line
	broken []int64 // where a line starts that is no record
	places map[string]int64
}

// active reports whether the log writes to the file.
func (f *text) active() bool {
	_, active := f.places[placeActive]
	return active
}

// view is every file of one log, by plain name.
type view map[string]*text

// names are the rotated files of v, oldest first.
func (v view) names() []string {
	names := slices.Sorted(maps.Keys(v))
	return slices.DeleteFunc(names, func(name string) bool { return v[name].active() })
}

// in lists the rotated files that place holds, oldest first, and their bytes.
func (v view) in(place string) (names []string, bytes int64) {
	for _, name := range v.names() {
		if size, held := v[name].places[place]; held {
			names, bytes = append(names, name), bytes+size
		}
	}
	return names, bytes
}

// where tells the places of each file, for a failure.
func (v view) where() string {
	var where strings.Builder
	for _, name := range slices.Sorted(maps.Keys(v)) {
		fmt.Fprintf(&where, "\n%s in %v:", name, v[name].places)
		for _, record := range v[name].lines {
			fmt.Fprintf(&where, " %d %s %s%s", record.Seq, record.Kind, record.RequestID, record.File)
		}
	}
	return where.String()
}

// fail ends the sequence and shows what the log's files hold.
func (u *unit) fail(t *rapid.T, v view, format string, args ...any) {
	t.Logf("%s holds%s", u.name, v.where())
	t.Fatalf(format, args...)
}

// look reads every file of u's log.
func (u *unit) look(t *rapid.T) view {
	v := view{}
	active, err := os.ReadFile(u.active())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	// Records hold no zero byte, so those after the last one are the filling.
	v[u.name+".log"] = parse(bytes.TrimRight(active, "\x00"), placeActive, int64(len(active)))
	places := map[string]string{placeLive: u.live, placeVault: u.vault()}
	for n := range u.r.all {
		places[u.r.label(n)] = u.r.folder(n)
	}
	for _, place := range slices.Sorted(maps.Keys(places)) {
		u.scan(t, v, place, places[place])
	}
	return v
}

// scan adds the files that folder holds to v.
func (u *unit) scan(t *rapid.T, v view, place, folder string) {
	entries, err := os.ReadDir(folder)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		plain, packed := strings.CutSuffix(name, ".gz")
		if !strings.HasPrefix(name, u.name+"-") || !strings.HasSuffix(plain, ".log") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		print := fmt.Sprint(place, name, info.Size(), info.ModTime())
		data, read := u.read[print]
		if !read {
			if data, err = os.ReadFile(filepath.Join(folder, name)); err == nil && packed {
				data, err = expand(data)
			}
			if err != nil {
				t.Fatalf("%s in %s: %v", name, place, err)
			}
			// So can a file end that was replaced after a failed write.
			data = bytes.TrimRight(data, "\x00")
			u.read[print] = data
		}
		known := v[plain]
		if known == nil {
			known = parse(data, place, 0)
			v[plain] = known
		} else if !bytes.Equal(known.data, data) {
			t.Fatalf("%s differs between %v and %s", plain, slices.Sorted(maps.Keys(known.places)), place)
		}
		known.places[place] += info.Size()
	}
}

func expand(stored []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(stored))
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(reader)
	return data, errors.Join(err, reader.Close())
}

// parse splits a file into its records.
func parse(data []byte, place string, size int64) *text {
	parsed := &text{data: data, places: map[string]int64{place: size}}
	var start int64
	for part := range bytes.Lines(data) {
		record := line{start: start}
		if json.Unmarshal(part, &record) != nil || record.ID == "" || !bytes.HasSuffix(part, []byte("\n")) {
			parsed.broken = append(parsed.broken, start)
		} else {
			parsed.lines = append(parsed.lines, record)
		}
		start += int64(len(part))
	}
	return parsed
}

// atHand lists the files that the log can read, oldest first and the active one
// last: those of its folder, and with archive those of the disk at its path.
func (u *unit) atHand(v view, archive bool) []string {
	names := v.names()
	files := make([]string, 0, len(names)+1)
	for _, name := range names {
		_, near := v[name].places[placeLive]
		if n := u.r.paths[u.path]; !near && archive && n >= 0 {
			_, near = v[name].places[u.r.label(n)]
		}
		if near {
			files = append(files, name)
		}
	}
	return append(files, u.name+".log")
}
