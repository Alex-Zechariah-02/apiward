// LoadProvisional reads the provisional activation with the base state.

package store_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestLoadProvisionalWithoutBase(t *testing.T) {
	st := open(t)
	a, record, found, err := st.LoadProvisional(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if a.Provisional != 0 {
		t.Fatalf("provisional revision %d in a store without one", a.Provisional)
	}
	if found {
		t.Fatalf("found activation %+v without a provisional base", record)
	}
}

func TestLoadProvisionalActivation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.db")
	provisional := storetest.Policy(false)
	storetest.Seed(t, path, storetest.Policy(false), storetest.Options{Provisional: &provisional, Deadline: time.Now().Add(time.Hour)})
	st, err := store.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	a, record, found, err := st.LoadProvisional(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("no activation found for the provisional base")
	}
	if a.Provisional == 0 {
		t.Fatal("the provisional base is missing from the authority")
	}
	if record.Revision != a.Provisional {
		t.Fatalf("activation revision %d, provisional revision %d", record.Revision, a.Provisional)
	}
	if record.Disposition != "" {
		t.Fatalf("disposition %q on an unresolved activation", record.Disposition)
	}
}
