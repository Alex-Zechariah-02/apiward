// A checkpoint signer's failure is reported rather than read as disabled signing.

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckpointSignerFailureIsLogged(t *testing.T) {
	// Serial: temporarily owns the process-wide default logger.
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	const unavailable = "signing key unavailable"
	failure := errors.New(unavailable)
	signer := func([]byte) (string, []byte, error) { return "", nil, failure }
	a := OpenAudit(filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: 1, Append: true, Signer: signer})
	if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: NewRequestID()}); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(context.Background()); !errors.Is(err, errUnsigned) {
		t.Fatalf("close without the last signature: %v, want %v", err, errUnsigned)
	}
	if cp := a.Checkpoint(); cp != nil {
		t.Fatalf("failed signer published a checkpoint: %+v", cp)
	}
	Flush(time.Minute)
	for line := range bytes.Lines(output.Bytes()) {
		var event struct {
			Level   string `json:"level"`
			Message string `json:"msg"`
			Error   string `json:"error"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatalf("log line is not JSON: %q (%v)", line, err)
		}
		if event.Level == slog.LevelError.String() && event.Message == "audit checkpoint not signed" && event.Error == unavailable {
			return
		}
	}
	t.Fatalf("checkpoint signing failure was not reported: %s", output.String())
}
