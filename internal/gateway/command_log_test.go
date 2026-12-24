// Rejected command lines report safe diagnostics without copying input secrets.

package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectedCommandsDoNotLogArguments(t *testing.T) {
	// Serial: owns stderr and the default logger for rejected Main calls.
	output, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	previous, logger := os.Stderr, slog.Default()
	t.Cleanup(func() {
		os.Stderr = previous
		slog.SetDefault(logger)
		if err := output.Close(); err != nil {
			t.Error(err)
		}
	})
	os.Stderr = output
	secret := rand.Text()
	for _, tc := range []struct {
		name, message string
		args          []string
	}{
		{"unknown command", "unknown command", []string{secret}},
		{"unknown option", "invalid command line", []string{"run", "--" + secret}},
		{"positional value", "invalid command line", []string{"run", "--config", filepath.Join(t.TempDir(), "missing.json"), secret}},
		{"version option", "version takes no options", []string{"version", secret}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := output.Truncate(0); err != nil {
				t.Fatal(err)
			}
			if _, err := output.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			if code := Main(tc.args); code != exitFailed {
				t.Fatalf("rejected command exited %d", code)
			}
			if _, err := output.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(output)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(secret)) {
				t.Error("CLI diagnostic exposed argument material")
			}
			var event struct {
				Level     string `json:"level"`
				Message   string `json:"msg"`
				Arguments *int   `json:"argument_count"`
			}
			first, _, _ := bytes.Cut(data, []byte("\n"))
			if err := json.Unmarshal(first, &event); err != nil || event.Level != slog.LevelError.String() || event.Message != tc.message {
				t.Error("missing canonical rejection diagnostic")
			}
			if tc.args[0] != secret && (event.Arguments == nil || *event.Arguments != len(tc.args)-1) {
				t.Error("missing or incorrect safe argument count")
			}
			if !strings.Contains(string(data), nativeUsage()) {
				t.Error("missing command usage")
			}
		})
	}
}
