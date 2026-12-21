// The Windows ephemeral port range: netsh reports the dynamic TCP ports
// outgoing connections draw from.

package gatewaytest

import "os/exec"

// dynamicPorts asks netsh for the TCP dynamic port range; fix restores the
// default range, which is above the test block.
func dynamicPorts() (low, high int, known bool, fix string, err error) {
	out, err := exec.Command("netsh", "int", "ipv4", "show", "dynamicport", "tcp").Output()
	if err != nil {
		return 0, 0, false, "", err
	}
	if low, high, err = parseNetsh(string(out)); err != nil {
		return 0, 0, false, "", err
	}
	return low, high, true, "netsh int ipv4 set dynamicport tcp start=49152 num=16384 in an administrator terminal", nil
}
