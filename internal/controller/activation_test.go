// Base establishment refusals: a stored draft damaged after it was staged.

package controller

import (
	"database/sql"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A stored draft whose document no longer matches its checksum is refused
// by genesis as damaged, as activation refuses it, not as a stale checksum.
func TestGenesisRefusesCorruptStoredDocument(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	document := mustJSON(storetest.Protected())
	db, openErr := sql.Open("sqlite", store.DatabaseURI(e.database)+"?_pragma=foreign_keys(ON)")
	_, modeErr := db.Exec(`UPDATE deployment SET mode = ?`, store.ModeBootstrap)
	_, baseErr := db.Exec(`UPDATE base SET confirmed = NULL`)
	_, stageErr := db.Exec(`INSERT INTO candidate (id, document, checksum, deny_all, status, actor, created_at) VALUES (1, ?, ?, 0, 'validated', 'admin', ?)`, []byte(document), store.DocumentChecksum(document), time.Now().UnixMilli())
	_, corruptErr := db.Exec(`UPDATE candidate SET document = ? WHERE id = 1`, []byte("corrupted"))
	if err := errors.Join(openErr, modeErr, baseErr, stageErr, corruptErr, db.Close()); err != nil {
		t.Fatal(err)
	}
	result, status := e.own(e.controllerConfig()).EstablishBase(t.Context(), GenesisBase, "admin", 1, store.DocumentChecksum(document))
	if status != http.StatusConflict || result.Reason != reasonCandidateIntegrity {
		t.Fatalf("genesis returned %d %+v", status, result)
	}
}
