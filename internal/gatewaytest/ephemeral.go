// The host's ephemeral port range checked against the test port block: a
// connection the tests open could take a port a gateway binds later, so
// checkEphemeral refuses the block before Main claims it when the range
// the host gives outgoing connections overlaps it.

package gatewaytest

import (
	"fmt"
	"strconv"
	"strings"
)

// parseNetsh reads the TCP dynamic port range from the output of
// `netsh int ipv4 show dynamicport tcp`.
func parseNetsh(out string) (low, high int, err error) {
	start, err := netshValue(out, "Start Port")
	if err != nil {
		return 0, 0, err
	}
	number, err := netshValue(out, "Number of Ports")
	if err != nil {
		return 0, 0, err
	}
	return start, start + number - 1, nil
}

// netshValue is the integer after the colon of the out line that starts
// with field.
func netshValue(out, field string) (int, error) {
	for line := range strings.Lines(out) {
		if !strings.HasPrefix(line, field) {
			continue
		}
		_, value, _ := strings.Cut(line, ":")
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return 0, fmt.Errorf("netsh output has no integer %q: %q", field, out)
		}
		return n, nil
	}
	return 0, fmt.Errorf("netsh output has no %q line: %q", field, out)
}

// parseRange reads the two white-space-separated integers of Linux's
// /proc/sys/net/ipv4/ip_local_port_range.
func parseRange(text string) (low, high int, err error) {
	fields := strings.Fields(text)
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("the local port range is not two integers: %q", text)
	}
	low, err = strconv.Atoi(fields[0])
	if err == nil {
		high, err = strconv.Atoi(fields[1])
	}
	if err != nil {
		return 0, 0, fmt.Errorf("the local port range is not two integers: %q", text)
	}
	return low, high, nil
}

type overlapError struct {
	first, last, low, high int
	fix                    string
}

func (e overlapError) Error() string {
	return fmt.Sprintf("test port block %d-%d overlaps this host's ephemeral ports %d-%d, so a connection can take a test port before the gateway binds it: run %s",
		e.first, e.last, e.low, e.high, e.fix)
}

// checkBlock refuses the test port block first-last when it overlaps the
// host's ephemeral ports low-high; fix is the command that moves the
// host's range aside.
func checkBlock(first, last, low, high int, fix string) error {
	if low <= last && first <= high {
		return overlapError{first: first, last: last, low: low, high: high, fix: fix}
	}
	return nil
}

// checkEphemeral refuses the block when the range that read gives (Main
// passes dynamicPorts) overlaps it, or when the range cannot be read (it then
// cannot show that the block is safe); a host without the range file is not
// checked.
func checkEphemeral(first, last int, read func() (low, high int, known bool, fix string, err error)) error {
	low, high, known, fix, err := read()
	if err != nil {
		return err
	}
	if !known {
		return nil
	}
	return checkBlock(first, last, low, high, fix)
}
