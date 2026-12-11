// The TCP ports a process listens on, read from the Windows listener table.
// netstat was used before: while thousands of connections open and close, it
// can print its header and no rows with exit status 0.

package gatewaytest

import (
	"encoding/binary"
	"strconv"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// listenerTable is the listener class of GetExtendedTcpTable, each row with
// its owning process (TCP_TABLE_OWNER_PID_LISTENER in TCP_TABLE_CLASS).
const listenerTable = 3

var extendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// tcpRow is MIB_TCPROW_OWNER_PID and tcp6Row MIB_TCP6ROW_OWNER_PID, with
// only the fields read named; the ports are in network byte order in the
// low 16 bits.
type tcpRow struct {
	_, _      uint32 // state, local address
	localPort uint32
	_, _      uint32 // remote address, remote port
	pid       uint32
}

type tcp6Row struct {
	_         [16]byte // local address
	_         uint32   // local scope
	localPort uint32
	_         [16]byte // remote address
	_, _, _   uint32   // remote scope, remote port, state
	pid       uint32
}

// ListeningPorts lists the TCP ports a process listens on, IPv4 and IPv6,
// as ss lists them on Linux. Tables without any listener fail the test
// instead of reading as no listener: the test's own receivers always listen.
func ListeningPorts(t *testing.T, pid int) []string {
	t.Helper()
	v4, v6 := listeners[tcpRow](t, windows.AF_INET), listeners[tcp6Row](t, windows.AF_INET6)
	if len(v4)+len(v6) == 0 {
		t.Fatal("the listener tables have no row")
	}
	var ports []string
	for _, row := range v4 {
		if int(row.pid) == pid {
			ports = append(ports, portOf(row.localPort))
		}
	}
	for _, row := range v6 {
		if int(row.pid) == pid {
			ports = append(ports, portOf(row.localPort))
		}
	}
	return ports
}

// portOf reads a port the table holds in network byte order.
func portOf(raw uint32) string {
	return strconv.FormatUint(uint64(raw&0xff<<8|raw>>8&0xff), 10)
}

// listeners reads the listener table of one address family. The size the
// first call reports can be too small if a listener opens before the second
// call; the call then reports the new size, so it is asked again, at most
// three times.
func listeners[Row tcpRow | tcp6Row](t *testing.T, family int) []Row {
	t.Helper()
	size := uint32(4096)
	for range 3 {
		buffer := make([]byte, size)
		code, _, _ := extendedTCPTable.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), listenerTable, 0)
		if windows.Errno(code) == windows.ERROR_INSUFFICIENT_BUFFER {
			continue
		}
		if code != 0 {
			t.Fatalf("GetExtendedTcpTable: %v", windows.Errno(code))
		}
		if len(buffer) < 4 {
			t.Fatalf("GetExtendedTcpTable: %d bytes cannot hold a row count", len(buffer))
		}
		count := binary.LittleEndian.Uint32(buffer)
		// The rows follow the count; a count the buffer cannot hold is never sliced.
		var row Row
		if uint64(count) > (uint64(len(buffer))-4)/uint64(unsafe.Sizeof(row)) {
			t.Fatalf("GetExtendedTcpTable: %d rows do not fit %d bytes", count, len(buffer))
		}
		return unsafe.Slice((*Row)(unsafe.Pointer(&buffer[4])), count)
	}
	t.Fatal("GetExtendedTcpTable: the table kept growing")
	return nil
}
