// How long a change waits for a security log that does not answer: an intent
// ends with its request, the record of a change already made does not.

package controller

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestIntentEndsWithItsRequest(t *testing.T) {
	t.Parallel()
	const room = 2 * time.Second
	for kind, want := range map[string]time.Duration{
		audit.TransitionIntent:    MaxAuditWait - room,
		audit.TransitionCommitted: MaxAuditWait,
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			folder := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				// The log's writer stops in its first signature until resume closes.
				signing, resume := make(chan struct{}, 1), make(chan struct{})
				log := audit.OpenAudit(filepath.Join(folder, "audit.log"), audit.Settings{
					MaxBytes: audit.DefaultAuditBytes, MaxFiles: audit.DefaultAuditFiles,
					Signer: func([]byte) (string, []byte, error) {
						select {
						case signing <- struct{}{}:
						default:
						}
						<-resume
						return "", nil, errors.New("test: no signature")
					},
				})
				<-signing
				c := &Controller{config: Config{AuditTimeout: MaxAuditWait}, audit: log}
				ctx, cancel := context.WithTimeout(t.Context(), MaxAuditWait-room)
				defer cancel()
				start := time.Now()
				if err := c.commitAudit(ctx, audit.Event{Kind: kind, Transition: "t"}); err == nil {
					t.Error("a held log took the record")
				}
				if took := time.Since(start); took != want {
					t.Errorf("waited %s, want %s", took, want)
				}
				close(resume)
				if err := log.Close(t.Context()); !errors.Is(err, audit.ErrIncomplete) {
					t.Errorf("close without the last signature: %v", err)
				}
			})
		})
	}
}
