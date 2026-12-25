// The loopback port offset's tests: fixed address cases plus the values
// Fetch's reader shares through a table, run against the gateway's Offset.

package demoports

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// A missed or doubled offset would bind another process's listener or misroute
// the demonstration to that process's services.
func TestOffsetAddresses(t *testing.T) {
	t.Setenv("EAT_PORT_OFFSET", "1000")
	for address, want := range map[string]string{
		"127.0.0.2:9480": "127.0.0.2:10480", "127.0.0.1:9440": "127.0.0.1:10440",
		"127.0.0.1:9450": "127.0.0.1:10450", "127.0.0.1:9501": "127.0.0.1:10501",
		"127.0.0.1:9505": "127.0.0.1:10505", "127.0.0.1:9605": "127.0.0.1:10605",
		"[::1]:9480": "[::1]:10480",
	} {
		got, err := Offset(address)
		if err != nil || got != want {
			t.Errorf("Offset(%q): %q, %v; want %q", address, got, err, want)
		}
	}
	for _, offset := range []string{"-1", "x", "1.5", "65536", "65535", " 1000", "1000 "} {
		t.Setenv("EAT_PORT_OFFSET", offset)
		if got, err := Offset("127.0.0.1:9605"); err == nil {
			t.Errorf("invalid offset %q accepted: %q", offset, got)
		}
	}
	for _, offset := range []string{"", "0"} {
		t.Setenv("EAT_PORT_OFFSET", offset)
		if got, err := Offset("127.0.0.1:9440"); err != nil || got != "127.0.0.1:9440" {
			t.Errorf("zero offset: %q %v", got, err)
		}
	}
}

// The values Fetch's reader accepts and refuses must behave alike here:
// EAT_PORT_OFFSET applies once to the loopback demo port's base.
func TestOffsetCases(t *testing.T) {
	// Serial: EAT_PORT_OFFSET is process-wide environment.
	table := filepath.Join("..", "..", "..", "fetch", "internal", "ports", "testdata", "offsets.json")
	source, err := os.Open(table)
	if err != nil {
		t.Fatalf("the shared offset table needs the Fetch repository beside this one: %v", err)
	}
	var offsets struct {
		Base     int            `json:"base"`
		Accepted map[string]int `json:"accepted"`
		Refused  []string       `json:"refused"`
	}
	decoder := json.NewDecoder(source)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&offsets); err != nil {
		t.Fatalf("decoding %s: %v", table, err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	if len(offsets.Accepted) == 0 || len(offsets.Refused) == 0 {
		t.Fatalf("%s holds %d accepted and %d refused offsets; want some of each", table, len(offsets.Accepted), len(offsets.Refused))
	}
	address := fmt.Sprintf("127.0.0.1:%d", offsets.Base)
	for value, number := range offsets.Accepted {
		t.Setenv("EAT_PORT_OFFSET", value)
		want := fmt.Sprintf("127.0.0.1:%d", offsets.Base+number)
		if got, err := Offset(address); err != nil || got != want {
			t.Errorf("offset %q: %q, %v; want %q", value, got, err, want)
		}
	}
	for _, value := range offsets.Refused {
		t.Setenv("EAT_PORT_OFFSET", value)
		if got, err := Offset(address); err == nil {
			t.Errorf("refused offset %q accepted: %q", value, got)
		}
	}
}
