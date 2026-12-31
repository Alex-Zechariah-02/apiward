// The programs that the tests run, built once per test binary, and the test
// ports of that binary.

package gatewaytest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Integration tests run the real gateway binary as a separate process, so a
// crash can be injected by terminating it and the database is exercised
// across real restarts. The binaries include: the gateway and the fixture
// APIs, each also with fault-injection points compiled in, and the demo tool.
var Binaries struct {
	Plain, Fault, Fixture, FixtureFault, Demo, Services, Accounts string
	race                                                          bool
}

// programs is the import path prefix of the gateway's programs the harness
// builds; the Fetch programs are built in the Fetch checkout.
const programs = "github.com/Alex-Zechariah-02/apiward/cmd/"

// fetchFolder is the Fetch checkout beside this repository, as in CI.
var fetchFolder = filepath.Join("..", "fetch")

// Ports runs the tests of a package that needs block's ports and none of the binaries.
func Ports(m *testing.M, block Block) {
	lock := claim(block)
	os.Exit(finish(m.Run(), "", lock))
}

// claim reserves one share of block, from which the process draws its ports (claimPorts).
func claim(block Block) io.Closer {
	first, last := block.ports()
	if err := checkEphemeral(first, last, dynamicPorts); err != nil {
		panic(err)
	}
	lock, err := claimPorts(first, last)
	if err != nil {
		panic(err)
	}
	return lock
}

// Main builds the binaries, runs the tests and removes the binaries.
// Each test package's TestMain calls it with its own block of test ports.
func Main(m *testing.M, block Block) {
	lock := claim(block)
	dir, err := os.MkdirTemp("", "apiward-bin")
	if err != nil {
		panic(err)
	}
	program := func(folder, name string) string {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		return filepath.Join(dir, folder, name)
	}
	Binaries.Plain, Binaries.Fixture = program("plain", "apiward"), program("plain", "testfixture")
	Binaries.Fault, Binaries.FixtureFault = program("fault", "apiward"), program("fault", "testfixture")
	Binaries.Demo, Binaries.Services, Binaries.Accounts = program("fetch", "demo"), program("fetch", "services"), program("fetch", "accounts")
	// GATEWAY_TEST_RACE builds the gateway and fixture processes with the
	// race detector, which requires cgo and a C toolchain.
	var race []string
	if os.Getenv("GATEWAY_TEST_RACE") != "" {
		race = []string{"-race"}
		Binaries.race = true
	}
	root, err := repositoryRoot()
	fetch := filepath.Join(root, fetchFolder)
	if _, missing := os.Stat(filepath.Join(fetch, "cmd", "demo")); err == nil && missing != nil {
		err = fmt.Errorf("the Fetch repository is not checked out at %s: clone github.com/Alex-Zechariah-02/fetch there", fetch)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(finish(1, dir, lock))
	}
	if err := build(dir, root, fetch, race); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(finish(1, dir, lock))
	}
	os.Exit(finish(m.Run(), dir, lock))
}

// build makes the programs in folders of dir. One go build for each folder compiles
// the packages that its programs share once, and the three run at the same time.
func build(dir, root, fetch string, race []string) error {
	gateway := []string{programs + "apiward", programs + "testfixture"}
	builds := []struct {
		folder, tags, module string
		packages             []string
	}{
		{"plain", "", root, gateway},
		{"fault", "faultinject", root, gateway},
		{"fetch", "", fetch, []string{"./cmd/demo", "./cmd/services", "./cmd/accounts"}},
	}
	failed := make([]error, len(builds))
	var running sync.WaitGroup
	for i, b := range builds {
		running.Go(func() {
			args := append([]string{"build", "-tags", b.tags, "-o", filepath.Join(dir, b.folder) + string(filepath.Separator)}, race...)
			cmd := exec.Command("go", append(args, b.packages...)...)
			cmd.Dir = b.module
			if out, err := cmd.CombinedOutput(); err != nil {
				failed[i] = fmt.Errorf("building %v: %w\n%s", b.packages, err, out)
			}
		})
	}
	running.Wait()
	return errors.Join(failed...)
}

// finish removes the build folder and releases the port lock; a folder it
// cannot remove or a lock it cannot release fails the run.
func finish(code int, dir string, lock io.Closer) int {
	if err := errors.Join(os.RemoveAll(dir), lock.Close()); err != nil {
		fmt.Fprintf(os.Stderr, "cleaning up after the tests in %s: %v\n", dir, err)
		return max(code, 1)
	}
	return code
}

// repositoryRoot is the folder of the gateway module that holds the running
// test package.
func repositoryRoot() (string, error) {
	output, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "", fmt.Errorf("finding the gateway module: %w", err)
	}
	return filepath.Dir(strings.TrimSpace(string(output))), nil
}
