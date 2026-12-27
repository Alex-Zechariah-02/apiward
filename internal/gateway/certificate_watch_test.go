// The daily warning about a data listener certificate that expires soon.

package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// The warning is recorded at the start and then once a day, with the expiry,
// until a reload brings a certificate that lasts longer.
func TestCertificateWarningRepeatsDaily(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		log := audit.OpenAudit(path, audit.Settings{MaxBytes: 1 << 20, MaxFiles: 2})
		lasting := func(d time.Duration) *tls.Certificate {
			return &tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(d)}}
		}
		s := &servingCertificate{logger: slog.New(slog.DiscardHandler)}
		soon := lasting(13 * day)
		s.current.Store(soon)
		done, ended := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(ended)
			s.watchExpiry(log, done)
		}()
		t.Cleanup(func() {
			close(done)
			<-ended
			if err := log.Close(context.Background()); err != nil {
				t.Error(err)
			}
		})
		warned := func() int {
			t.Helper()
			n := 0
			for line := range strings.Lines(strings.TrimSpace(string(gatewaytest.ReadAudit(t, path)))) {
				var e struct {
					Kind    string    `json:"kind"`
					Expires time.Time `json:"expires_at"`
				}
				if err := json.Unmarshal([]byte(line), &e); err != nil {
					t.Fatalf("%q: %v", line, err)
				}
				if e.Kind != "tls.certificate_expiring" {
					continue
				}
				n++
				if !e.Expires.Equal(soon.Leaf.NotAfter) {
					t.Errorf("the warning names %v, the certificate ends at %v", e.Expires, soon.Leaf.NotAfter)
				}
			}
			return n
		}
		for _, step := range []struct {
			name string
			wait time.Duration
			want int
		}{{"at the start", 0, 1}, {"just before a day", day - time.Second, 1}, {"after a day", time.Second, 2}, {"after two days", day, 3}} {
			synctest.Sleep(step.wait)
			if got := warned(); got != step.want {
				t.Fatalf("%s: %d warnings, want %d", step.name, got, step.want)
			}
		}
		s.current.Store(lasting(90 * day))
		synctest.Sleep(2 * day)
		if got := warned(); got != 3 {
			t.Fatalf("%d warnings with a certificate that lasts, want the 3 from before", got)
		}
	})
}

// A daily check that comes after the log's last producer has nothing to record in,
// so the watch ends and the stop stays complete.
func TestCertificateWatchEndsWithTheLog(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		log := audit.OpenAudit(filepath.Join(t.TempDir(), "audit.log"), audit.Settings{MaxBytes: 1 << 20, MaxFiles: 2})
		s := &servingCertificate{logger: slog.New(slog.DiscardHandler)}
		s.current.Store(&tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(24 * time.Hour)}})
		done, ended := make(chan struct{}), make(chan struct{})
		defer close(done)
		go func() {
			defer close(ended)
			s.watchExpiry(log, done)
		}()
		synctest.Wait()
		if err := log.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(25 * time.Hour)
		select {
		case <-ended:
		default:
			t.Error("the watch goes on without its log")
		}
	})
}
