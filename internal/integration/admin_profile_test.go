// Runtime profiles of the gateway program: off unless the settings ask for
// them, never on another listener, and no delay for a stop.

package integration

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

const heapProfile = "/admin/profiles/heap"

func TestAdminProfiles(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	if code, body, _ := e.HarnessCall(http.MethodGet, heapProfile, ""); code != http.StatusNotFound {
		t.Fatalf("profiling off: %d %+.200q", code, body)
	}

	e.WriteConfig(gatewaytest.ConfigOptions{Admin: map[string]any{"admin_profiling": true}})
	e.Interruptible = true
	e.Start(gatewaytest.Binaries.Plain)
	for name, address := range map[string]string{"data": e.DataAddr, "metrics": e.Metrics} {
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + address + heapProfile)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("the %s listener answers a profile with %d", name, resp.StatusCode)
		}
	}
	// The block profile names a function only when the gateway samples.
	code, body, _ := e.HarnessCall(http.MethodGet, "/admin/profiles/block", "")
	if content := unzipped(t, code, body); !bytes.Contains(content, []byte("runtime.selectgo")) {
		t.Error("the block profile holds no sample")
	}

	reply := make(chan string, 1)
	go func() {
		code, body, _ := e.HarnessCall(http.MethodGet, "/admin/profiles/cpu?seconds=60", "")
		if code != http.StatusOK {
			body = ""
		}
		reply <- body
	}()
	e.EventsWhen(func(events []map[string]any) bool {
		for _, ev := range events {
			if ev["kind"] == "admin.read" && ev["path"] == "/admin/profiles/cpu" {
				return ev["actor"] == gatewaytest.HarnessAdmin
			}
		}
		return false
	})
	begun := time.Now()
	gatewaytest.Interrupt(t, e.Process)
	if exit := e.WaitExit(); exit != 0 {
		t.Fatalf("a stop during a CPU profile exited %d\n%s", exit, e.Output)
	}
	if took := time.Since(begun); took >= controller.ShutdownWait {
		t.Errorf("a CPU profile held the stop for %v", took)
	}
	unzipped(t, http.StatusOK, <-reply)
}

// unzipped returns the content of a complete pprof profile.
func unzipped(t *testing.T, code int, body string) []byte {
	t.Helper()
	if code != http.StatusOK {
		t.Fatalf("profile: %d %+.200q", code, body)
	}
	reader, err := gzip.NewReader(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return content
}
