//go:build !windows

// The ephemeral port range outside Windows: the sysctl file that names the
// local ports outgoing connections draw from.

package gatewaytest

import (
	"errors"
	"io/fs"
	"os"
)

// dynamicPorts reads /proc/sys/net/ipv4/ip_local_port_range; a host
// without it reports the range unknown. fix restores the Linux default
// range, which is above the test block.
func dynamicPorts() (low, high int, known bool, fix string, err error) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if errors.Is(err, fs.ErrNotExist) {
		return 0, 0, false, "", nil
	}
	if err != nil {
		return 0, 0, false, "", err
	}
	if low, high, err = parseRange(string(data)); err != nil {
		return 0, 0, false, "", err
	}
	return low, high, true, `sudo sysctl -w net.ipv4.ip_local_port_range="32768 60999"`, nil
}
