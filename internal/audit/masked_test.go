// An unknown outcome keeps the address as its admission recorded it.

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnknownOutcomeKeepsTheMaskedAddress(t *testing.T) {
	t.Parallel()
	for name, privacy := range map[string]Privacy{
		"prefix": {Mode: AddressPrefix},
		"hash":   {Mode: AddressHash, Key: []byte(strings.Repeat("k", MinAddressKey))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			settings := Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true, OutcomeWindow: time.Hour, Privacy: privacy}
			first := OpenAudit(path, settings)
			if err := first.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: "r", ClientAddress: "192.0.2.77"}); err != nil {
				t.Fatal(err)
			}
			crashed := readBytes(t, path)
			if err := first.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, crashed, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := OpenAudit(path, settings).Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			addresses := map[string]string{}
			for _, e := range records(t, path) {
				addresses[e.Kind] = e.ClientAddress
			}
			if want := addresses[RequestAdmitted]; want == "" || addresses[RequestUnknown] != want {
				t.Errorf("admitted from %q, unknown outcome of %q", want, addresses[RequestUnknown])
			}
		})
	}
}
