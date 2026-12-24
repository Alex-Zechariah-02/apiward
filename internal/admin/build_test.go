// The version command's text: one fact per line, in a fixed order.

package admin

import "testing"

func TestVersionTextFormat(t *testing.T) {
	t.Parallel()
	build := buildInfo{Version: "v1.2.3", Go: "go1.99.0", Modules: []buildModule{
		{ID: "jwt", Phase: "identity", Version: "v1"},
		{ID: "probe", Phase: "validate", Version: "v2"},
	}}
	const want = "version v1.2.3\ngo go1.99.0\nmodule jwt identity v1\nmodule probe validate v2\n"
	if got := build.text(); got != want {
		t.Fatalf("version text %q, want %q", got, want)
	}
}
