// Tests Linux block-to-byte multiplication overflow saturation.

package securitylog

import (
	"math"
	"syscall"
	"testing"
)

func TestMulBytesSaturatesOverflow(t *testing.T) {
	cases := []struct {
		name   string
		blocks uint64
		bsize  int64
		want   int64
	}{
		{name: "normal", blocks: 1024, bsize: 4096, want: 4194304},
		{name: "zero_bsize", blocks: 1024, bsize: 0, want: 0},
		{name: "negative_bsize", blocks: 1024, bsize: -4096, want: 0},
		{name: "overflow_int64", blocks: math.MaxInt64/4096 + 1, bsize: 4096, want: math.MaxInt64},
		{name: "overflow_uint64", blocks: math.MaxUint64, bsize: 4096, want: math.MaxInt64},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mulBytes(tc.blocks, tc.bsize); got != tc.want {
				t.Fatalf("mulBytes(%d, %d) = %d, want %d", tc.blocks, tc.bsize, got, tc.want)
			}
		})
	}
}

// A block size the kernel never reports gives an unknown space on the
// device it was read from; a real one multiplies blocks by it.
func TestSpaceOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		stats syscall.Statfs_t
		want  Space
	}{
		{"zero block size", syscall.Statfs_t{Bsize: 0}, Space{Free: -1, Total: -1, ID: "42"}},
		{"negative block size", syscall.Statfs_t{Bsize: -4096}, Space{Free: -1, Total: -1, ID: "42"}},
		{"counted", syscall.Statfs_t{Bavail: 10, Blocks: 20, Bsize: 4096}, Space{Free: 40960, Total: 81920, ID: "42"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := spaceOf(&tc.stats, 42); got != tc.want {
				t.Errorf("spaceOf(%+v, 42) = %+v, want %+v", tc.stats, got, tc.want)
			}
		})
	}
}

func TestBlockBytes(t *testing.T) {
	const page = 4096
	for _, tc := range []struct {
		name         string
		blocks, size uint64
		want         int64
	}{
		{"ordinary product", 12, page, 12 * page},
		{"signed maximum", math.MaxInt64, 1, math.MaxInt64},
		{"above signed range", math.MaxInt64 + 1, 1, math.MaxInt64},
		{"above unsigned range", 1<<52 + 1, page, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mulBytes(tc.blocks, int64(tc.size)); got != tc.want {
				t.Fatalf("mulBytes(%d, %d) = %d, want %d", tc.blocks, tc.size, got, tc.want)
			}
		})
	}
}
