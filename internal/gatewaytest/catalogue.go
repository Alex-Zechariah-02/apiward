// The fixture policy and its operation catalogue, and the tokens and roles
// scenarios use.

package gatewaytest

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
	fixture "github.com/Alex-Zechariah-02/apiward/internal/testfixture"
)

// OrdersCreateSchema states the request shape the orders fixture accepts;
// business rules such as known items, ownership and the quantity range stay
// with the fixture.
const OrdersCreateSchema = `{"type":"object","additionalProperties":false,"required":["customer","item","quantity"],"properties":{` +
	// 64 characters is a test convention: the values are short identifiers.
	`"customer":{"type":"string","minLength":1,"maxLength":64},` +
	`"item":{"type":"string","minLength":1,"maxLength":64},` +
	`"quantity":{"type":"integer"}}}`

// InventoryAdjustSchema is the request shape the inventory fixture accepts,
// with the fixture's own bound on the change.
func InventoryAdjustSchema() string {
	return fmt.Sprintf(`{"type":"object","additionalProperties":false,"required":["delta"],"properties":{`+
		`"delta":{"type":"integer","minimum":%d,"maximum":%d}}}`, -fixture.MaxAdjustment, fixture.MaxAdjustment)
}

// fixtureRate is the rate rule on every authenticated fixture operation. It
// is wide enough that no catalogue replay reaches it; rate tests use their
// own, tighter rules.
func fixtureRate() *policy.RateRule {
	return storetest.Rate(100, 60)
}

// FixturePolicy is the gateway policy for the three fixtures. It is written
// here by hand from the fixture contract, not generated from the catalogue,
// so a comparison between the two is meaningful.
func FixturePolicy(fixtures map[string]*FixtureProcess) policy.Policy {
	return policy.Policy{
		SchemaVersion: policy.SchemaVersion,
		Profile:       policy.ProfileCore,
		Upstreams: []policy.Upstream{
			{ID: "orders-svc", Dial: fixtureAddr(fixtures, "orders")},
			{ID: "inventory-svc", Dial: fixtureAddr(fixtures, "inventory")},
			{ID: "reports-svc", Dial: fixtureAddr(fixtures, "reports")},
		},
		APIs: []policy.API{
			{ID: "orders", Upstream: "orders-svc"},
			{ID: "inventory", Upstream: "inventory-svc"},
			{ID: "reports", Upstream: "reports-svc"},
		},
		Operations: []policy.Operation{
			{ID: "orders.list", API: "orders", Method: "GET", Target: "/orders", Access: "allow", Auth: "required", Rate: fixtureRate()},
			{ID: "orders.get", API: "orders", Method: "GET", Target: "/orders/*", Access: "allow", Auth: "required", Rate: fixtureRate()},
			{ID: "orders.create", API: "orders", Method: "POST", Target: "/orders", Access: "allow", Auth: "required",
				// 1024 bytes bounds both fixture writes; their bodies hold a few short fields.
				Body: storetest.JSONBody(1024, OrdersCreateSchema), Rate: fixtureRate()},
			{ID: "inventory.health", API: "inventory", Method: "GET", Target: "/inventory/health", Access: "allow", Auth: "none"},
			{ID: "inventory.get", API: "inventory", Method: "GET", Target: "/inventory/items/*", Access: "allow", Auth: "required", Rate: fixtureRate()},
			{ID: "inventory.adjust", API: "inventory", Method: "PATCH", Target: "/inventory/items/*", Access: "allow", Auth: "required",
				Body: storetest.JSONBody(1024, InventoryAdjustSchema()), Rate: fixtureRate()},
			{ID: "reports.sales", API: "reports", Method: "GET", Target: "/reports/sales", Access: "allow", Auth: "required", Rate: fixtureRate()},
			{ID: "reports.summary", API: "reports", Method: "GET", Target: "/reports/summary", Access: "allow", Auth: "required", Rate: fixtureRate()},
		},
		Roles: []policy.Role{{ID: "CUSTOMER"}, {ID: "STAFF"}, {ID: "MANAGER"}},
		Permits: []policy.Permit{
			{Role: "STAFF", Operation: "orders.list"},
			{Role: "MANAGER", Operation: "orders.list"},
			{Role: "CUSTOMER", Operation: "orders.get"},
			{Role: "STAFF", Operation: "orders.get"},
			{Role: "CUSTOMER", Operation: "orders.create"},
			{Role: "STAFF", Operation: "inventory.get"},
			{Role: "MANAGER", Operation: "inventory.get"},
			{Role: "STAFF", Operation: "inventory.adjust"},
			{Role: "MANAGER", Operation: "reports.sales"},
			{Role: "STAFF", Operation: "reports.summary"},
			{Role: "MANAGER", Operation: "reports.summary"},
		},
	}
}

// fixtureAddr is the API address of the named fixture. A set without it is
// a test setup error, so it panics as MustJSON does.
func fixtureAddr(fixtures map[string]*FixtureProcess, name string) string {
	f, ok := fixtures[name]
	if !ok || f == nil {
		panic(fmt.Sprintf("FixturePolicy: no %s fixture", name))
	}
	return f.Addr
}

// Bearer is the Authorization header pair carrying a valid token for subject.
func Bearer(t *testing.T, subject string) []string {
	t.Helper()
	return []string{"Authorization", "Bearer " + Issuer.TokenFor(t, subject)}
}

// CatalogueRoles gives each catalogue subject's roles in the form the gateway
// forwards them: sorted and comma-separated.
func CatalogueRoles(c fixture.Catalogue) map[string]string {
	roles := map[string]string{}
	for _, s := range c.Subjects {
		roles[s.ID] = strings.Join(slices.Sorted(slices.Values(s.Roles)), ",")
	}
	return roles
}

func LoadCatalogue(t *testing.T) fixture.Catalogue {
	t.Helper()
	c, err := fixture.LoadCatalogue()
	if err != nil {
		t.Fatalf("catalogue: %v", err)
	}
	return c
}
