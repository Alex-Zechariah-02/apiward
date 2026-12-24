// The Fetch demonstration's topology: e2e/topology.json of the Fetch
// checkout is the one source of the demo listener addresses, the service
// names, the state file names and the account password that the gateway's
// Fetch stack tests and the demo command share.

package gatewaytest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// DemoTopology is the Fetch demonstration's layout: the gateway's listener
// addresses, its state file names, the demo accounts' password and each
// service with its API and control listeners.
type DemoTopology struct {
	Admin    string        `json:"admin"`
	Data     string        `json:"data"`
	Metrics  string        `json:"metrics"`
	Site     string        `json:"site"`
	Database string        `json:"database"`
	Audit    string        `json:"audit"`
	Password string        `json:"password"`
	Services []DemoService `json:"services"`
}

// DemoService is one service of the Fetch demonstration: its name, its API
// listener behind the gateway and its test control listener.
type DemoService struct {
	Name    string `json:"name"`
	API     string `json:"api"`
	Control string `json:"control"`
}

// Service returns the demonstration's service of that name, or false for a
// name the topology does not list.
func (d DemoTopology) Service(name string) (DemoService, bool) {
	for _, service := range d.Services {
		if service.Name == name {
			return service, true
		}
	}
	return DemoService{}, false
}

// Addresses is every listener address of the demonstration: the gateway's
// and each service's API and control listeners.
func (d DemoTopology) Addresses() []string {
	addresses := []string{d.Admin, d.Data, d.Metrics, d.Site}
	for _, service := range d.Services {
		addresses = append(addresses, service.API, service.Control)
	}
	return addresses
}

// FreeTopology moves the demonstration to free ports of this process: it sets
// EAT_PORT_OFFSET until the test ends, for the demo command too, and returns
// the layout there. The caller's test is serial.
func FreeTopology(t *testing.T) DemoTopology {
	t.Helper()
	t.Setenv("EAT_PORT_OFFSET", "0")
	var addresses []netip.AddrPort
	for _, text := range ReadTopology(t).Addresses() {
		address, err := netip.ParseAddrPort(text)
		if err != nil {
			t.Fatal(err)
		}
		addresses = append(addresses, address)
	}
	t.Setenv("EAT_PORT_OFFSET", strconv.Itoa(freeOffset(t, addresses)))
	return ReadTopology(t)
}

// ReadTopology reads the Fetch checkout's e2e/topology.json and returns the
// layout with each address moved by EAT_PORT_OFFSET. An unknown member, an
// empty text member or a missing service fails the test: the file and the
// demo command must describe the same stack.
func ReadTopology(t *testing.T) DemoTopology {
	t.Helper()
	root, err := repositoryRoot()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, fetchFolder, "e2e", "topology.json"))
	if err != nil {
		t.Fatal(err)
	}
	var topology DemoTopology
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&topology); err != nil {
		t.Fatalf("the Fetch topology is not valid: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		t.Fatal("the Fetch topology holds data after the JSON value")
	}
	members := map[string]string{
		"admin":    topology.Admin,
		"data":     topology.Data,
		"metrics":  topology.Metrics,
		"site":     topology.Site,
		"database": topology.Database,
		"audit":    topology.Audit,
		"password": topology.Password,
	}
	for name, text := range members {
		if text == "" {
			t.Fatalf("the Fetch topology's %s is empty", name)
		}
	}
	if len(topology.Services) == 0 {
		t.Fatal("the Fetch topology lists no service")
	}
	for _, service := range topology.Services {
		if service.Name == "" || service.API == "" || service.Control == "" {
			t.Fatalf("the Fetch topology's service %q has an empty member", service.Name)
		}
	}
	topology.Admin = DemoTestAddress(t, topology.Admin)
	topology.Data = DemoTestAddress(t, topology.Data)
	topology.Metrics = DemoTestAddress(t, topology.Metrics)
	topology.Site = DemoTestAddress(t, topology.Site)
	for i := range topology.Services {
		topology.Services[i].API = DemoTestAddress(t, topology.Services[i].API)
		topology.Services[i].Control = DemoTestAddress(t, topology.Services[i].Control)
	}
	return topology
}
