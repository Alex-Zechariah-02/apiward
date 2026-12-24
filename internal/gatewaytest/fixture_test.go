// The fixture reads the header names that the gateway sends.

package gatewaytest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	fixture "github.com/Alex-Zechariah-02/apiward/internal/testfixture"
)

// The fixture imports no gateway package, so it writes the names out: this
// comparison fails when only one side is renamed.
func TestFixtureReadsGatewayHeaders(t *testing.T) {
	t.Parallel()
	service, err := fixture.New("orders")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/orders", http.NoBody)
	request.Header.Set(policy.SubjectHeader, "cust-001")
	request.Header.Set(policy.RolesHeader, "CUSTOMER")
	request.Header.Set(policy.GenerationHeader, "r7")
	answer := httptest.NewRecorder()
	service.ServeHTTP(answer, request)
	if answer.Code != http.StatusOK {
		t.Fatalf("GET /orders: %d %s", answer.Code, answer.Body)
	}

	secret := strings.Repeat("s", 32) // the fixture's minimum length
	read := httptest.NewRequest(http.MethodGet, fixture.ReceiptsPath, http.NoBody)
	read.Header.Set("Authorization", "Bearer "+secret)
	reply := httptest.NewRecorder()
	service.Control([]byte(secret)).ServeHTTP(reply, read)
	var body struct{ Receipts []fixture.Receipt }
	if err := json.Unmarshal(reply.Body.Bytes(), &body); err != nil || len(body.Receipts) != 1 {
		t.Fatalf("receipts: %v %s", err, reply.Body)
	}
	if r := body.Receipts[0]; r.Subject != "cust-001" || r.Roles != "CUSTOMER" || r.Generation != "r7" {
		t.Fatalf("receipt %+v, want the subject, roles and generation sent", r)
	}
}
