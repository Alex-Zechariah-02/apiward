// The ephemeral-range parsers and the block overlap check: the host is
// never queried, the inputs are canned command and file text.

package gatewaytest

import (
	"errors"
	"testing"
)

func TestParseNetsh(t *testing.T) {
	t.Parallel()
	low, high, err := parseNetsh("Protocol tcp Dynamic Port Range\r\n---------------------------------\r\nStart Port : 1024\r\nNumber of Ports : 64511\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if low != 1024 || high != 65534 {
		t.Errorf("parseNetsh = %d-%d, want 1024-65534", low, high)
	}
	low, high, err = parseNetsh("Start Port : 49152\r\nNumber of Ports : 16384\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if low != 49152 || high != 65535 {
		t.Errorf("parseNetsh = %d-%d, want 49152-65535", low, high)
	}
	if _, _, err := parseNetsh("Number of Ports : 64511\r\n"); err == nil {
		t.Error("parseNetsh accepted output without a Start Port line")
	}
}

func TestParseRange(t *testing.T) {
	t.Parallel()
	low, high, err := parseRange("32768\t60999\n")
	if err != nil {
		t.Fatal(err)
	}
	if low != 32768 || high != 60999 {
		t.Errorf("parseRange = %d-%d, want 32768-60999", low, high)
	}
	if _, _, err := parseRange("32768\n"); err == nil {
		t.Error("parseRange accepted a single integer")
	}
}

func TestCheckBlock(t *testing.T) {
	t.Parallel()
	const fix = "FIX COMMAND"
	for _, c := range []struct {
		low, high int
		overlap   bool
	}{
		{1024, 65534, true},   // the block sits inside the range
		{49152, 65535, false}, // the Windows default, above the block
		{32768, 60999, false}, // the Linux default, above the block
		{28999, 30000, true},  // touches the block's last port
		{1024, 24000, true},   // ends on the block's first port
		{20000, 23999, false}, // ends just below the block
	} {
		err := checkBlock(24000, 28999, c.low, c.high, fix)
		if !c.overlap {
			if err != nil {
				t.Errorf("checkBlock(%d-%d): %v", c.low, c.high, err)
			}
			continue
		}
		var o overlapError
		if !errors.As(err, &o) {
			t.Errorf("checkBlock(%d-%d) gave %v, want overlapError", c.low, c.high, err)
			continue
		}
		if o.fix != fix {
			t.Errorf("overlap error fix %q, want %q", o.fix, fix)
		}
	}
}
