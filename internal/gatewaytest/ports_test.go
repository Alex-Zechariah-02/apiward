// Harness checks needing no built binaries: test-port issue (a port returns
// to the pool when the test that took it ends, test processes of one package
// draw from separate sub-blocks) and the body helpers' size guards.

package gatewaytest

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// usePorts sets the port block of this process for one test and restores
// the previous block when it ends.
func usePorts(t *testing.T, first, last int) {
	issuedPorts.Lock()
	before, seen := [2]int{issuedPorts.first, issuedPorts.last}, issuedPorts.seen
	issuedPorts.first, issuedPorts.last, issuedPorts.seen = first, last, map[int]bool{}
	issuedPorts.Unlock()
	t.Cleanup(func() {
		issuedPorts.Lock()
		defer issuedPorts.Unlock()
		issuedPorts.first, issuedPorts.last, issuedPorts.seen = before[0], before[1], seen
	})
}

func TestFreeAddrReusesReleasedPorts(t *testing.T) {
	const first, last = 30000, 30009
	usePorts(t, first, last)
	var ports []int
	held := map[int]bool{}
	for i := range 15 {
		t.Run(fmt.Sprintf("draw-%d", i), func(t *testing.T) {
			addr := FreeAddr(t)
			ta, err := net.ResolveTCPAddr("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			ports = append(ports, ta.Port)
			if held[ta.Port] {
				t.Errorf("port %d issued while still held", ta.Port)
			}
			held[ta.Port] = true
			t.Cleanup(func() { delete(held, ta.Port) })
		})
	}
	for _, port := range ports {
		if port < first || port > last {
			t.Errorf("port %d outside the block %d-%d", port, first, last)
		}
	}
}

// childPorts names the block a child process of TestPortBlocksPerProcess
// claims from.
const childPorts = "GATEWAYTEST_CHILD_PORTS"

func TestPortBlocksPerProcess(t *testing.T) {
	const children = 4
	type child struct {
		cmd   *exec.Cmd
		stdin io.WriteCloser
		lines *bufio.Scanner
	}
	var started []child
	for i := range children {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPortBlockChild$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), childPorts+"=30100-30499")
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = cmd.Stdout
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		c := child{cmd, stdin, bufio.NewScanner(stdout)}
		t.Cleanup(func() {
			c.stdin.Close()
			if err := c.cmd.Wait(); err != nil {
				t.Errorf("child %d wait: %v", i, err)
			}
		})
		started = append(started, c)
	}
	var blocks [][2]int
	for i, c := range started {
		// Each child reports its block, then holds its ports until its input closes.
		var block [2]int
		held, reported := false, false
		for c.lines.Scan() {
			line := c.lines.Text()
			if _, err := fmt.Sscanf(strings.TrimSpace(line), "block %d-%d", &block[0], &block[1]); err == nil {
				reported = true
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(line), "holding") {
				held = true
				break
			}
			t.Logf("child %d: %s", i, line)
		}
		if err := c.lines.Err(); err != nil {
			t.Errorf("child %d read: %v", i, err)
		}
		if !held {
			t.Errorf("child %d ended before holding its ports (block %v)", i, block)
		}
		// A child that never reported a block would compare as the zero block.
		if !reported || block[0] <= 0 || block[1] < block[0] {
			t.Errorf("child %d reported no valid block (%v)", i, block)
		}
		blocks = append(blocks, block)
	}
	for i := range blocks {
		for j := i + 1; j < len(blocks); j++ {
			if blocks[i][0] <= blocks[j][1] && blocks[j][0] <= blocks[i][1] {
				t.Errorf("children %d and %d draw from overlapping blocks %v and %v", i, j, blocks[i], blocks[j])
			}
		}
	}
}

// TestPortBlockChild is the child process of TestPortBlocksPerProcess: it
// claims a block, binds ports drawn from it and holds them until its input
// closes.
func TestPortBlockChild(t *testing.T) {
	spec := os.Getenv(childPorts)
	if spec == "" {
		t.Skip("runs as a child of TestPortBlocksPerProcess")
	}
	var first, last int
	if _, err := fmt.Sscanf(spec, "%d-%d", &first, &last); err != nil {
		t.Fatal(err)
	}
	lock, err := claimPorts(first, last)
	if err != nil {
		t.Fatal(err)
	}
	defer closeChecked(t, lock)
	issuedPorts.Lock()
	fmt.Printf("block %d-%d\n", issuedPorts.first, issuedPorts.last)
	issuedPorts.Unlock()
	for range 20 {
		l, err := net.Listen("tcp", FreeAddr(t))
		if err != nil {
			t.Fatalf("bind: %v", err)
		}
		defer l.Close()
	}
	fmt.Println("holding")
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

// A process in WSL and one on Windows run side by side and cannot see each
// other's claims, so their shares must differ.
func TestSystemsUseSeparateShares(t *testing.T) {
	t.Parallel()
	windows, linux := firstShare("windows"), firstShare("linux")
	if max(windows, linux)-min(windows, linux) < portShares/2 {
		t.Errorf("shares from %d on Windows and from %d on Linux overlap: each system has %d", windows, linux, portShares/2)
	}
}

// TestClaimPortsRejectsANarrowBlock: a block under twice the shares cannot
// give each share a lock port and one to draw, so it must be refused rather
// than leave the share loop with a span under 2.
func TestClaimPortsRejectsANarrowBlock(t *testing.T) {
	_, err := claimPorts(30600, 30609)
	if err == nil {
		t.Fatal("claimPorts accepted a block narrower than the minimum")
	}
	var narrow narrowBlockError
	if !errors.As(err, &narrow) || narrow.minimum != 2*portShares {
		t.Fatalf("claimPorts error does not name the minimum: %v", err)
	}
}

// TestRevisionArgsRejectsBadJSON: an invalid schema must not become a nil
// revision document.
func TestRevisionArgsRejectsBadJSON(t *testing.T) {
	p := policy.Policy{
		Operations: []policy.Operation{
			{Headers: json.RawMessage(`{`)},
		},
	}
	if _, err := storetest.Revision(p); err == nil {
		t.Fatal("Revision accepted invalid JSON")
	}
}

// TestChunkedBodyRejectsBadSize: a chunk size under one must fail at once,
// not loop forever on a body that never shrinks.
func TestChunkedBodyRejectsBadSize(t *testing.T) {
	done := make(chan bool, 1)
	go func() {
		defer func() { done <- recover() != nil }()
		ChunkedBody(`{"a":1}`, 0)
	}()
	select {
	case panicked := <-done:
		if !panicked {
			t.Error("ChunkedBody returned without a failure for a chunk size of zero")
		}
	case <-time.After(5 * time.Second):
		t.Error("ChunkedBody with a chunk size of zero did not fail")
	}
}
