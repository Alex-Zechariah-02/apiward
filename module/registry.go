// Module registration: controls are validated once, then read as sorted lists.

package module

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"
	"runtime/debug"
	"slices"
	"sync"
)

// Registry is an immutable set of validated modules. A nil Registry reads Default.
type Registry struct {
	registered []Info
	extensions []Control
}

// buildVersion is the version the running binary reports, or "(devel)".
func buildVersion() string {
	version := "(devel)"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		version = info.Main.Version
	}
	return version
}

// NewRegistry validates controls once, adds them to the built-ins and returns
// an immutable registry sorted by phase and ID.
func NewRegistry(controls ...Control) (*Registry, error) {
	seed := builtins()
	candidates := make([]Control, 0, len(seed)+len(controls))
	version := buildVersion()
	for _, info := range seed {
		info.Version = version
		candidates = append(candidates, builtin{info})
	}
	candidates = append(candidates, controls...)

	ids := make(map[string]bool, len(candidates))
	infos := make([]Info, 0, len(candidates))
	extensionList := make([]Control, 0, len(controls))
	for i, c := range candidates {
		if c == nil {
			return nil, errors.New("module: nil control")
		}
		value := reflect.ValueOf(c)
		kind := value.Kind()
		nilable := kind == reflect.Chan || kind == reflect.Func || kind == reflect.Map ||
			kind == reflect.Pointer || kind == reflect.Slice
		if nilable && value.IsNil() {
			return nil, errors.New("module: nil control")
		}
		info := c.Info()
		switch {
		case !ValidID(info.ID):
			return nil, fmt.Errorf("module: invalid ID %q", info.ID)
		case info.Phase < Ingress || info.Phase > Validate:
			return nil, fmt.Errorf("module %s: invalid phase %d", info.ID, info.Phase)
		case reservedMember(info.ID):
			return nil, fmt.Errorf("module %s: the ID names an operation member", info.ID)
		case ids[info.ID]:
			return nil, fmt.Errorf("module %s: already registered", info.ID)
		}
		ids[info.ID] = true
		wrapped := registered{Control: c, info: info}
		infos = append(infos, wrapped.Info())
		if i >= len(seed) {
			extensionList = append(extensionList, wrapped)
		}
	}
	slices.SortFunc(infos, func(a, b Info) int {
		return cmp.Or(cmp.Compare(a.Phase, b.Phase), cmp.Compare(a.ID, b.ID))
	})
	slices.SortFunc(extensionList, func(a, b Control) int {
		x, y := a.Info(), b.Info()
		return cmp.Or(cmp.Compare(x.Phase, y.Phase), cmp.Compare(x.ID, y.ID))
	})
	return &Registry{registered: infos, extensions: extensionList}, nil
}

var defaultRegistry = sync.OnceValue(buildDefault)

// A bad built-in means the binary itself is inconsistent, so it never starts.
func buildDefault() *Registry {
	registry, err := NewRegistry()
	if err != nil {
		panic(err)
	}
	return registry
}

// Default returns an isolated copy of the registry holding the gateway's
// built-in controls.
func Default() *Registry {
	registry := *defaultRegistry()
	return &registry
}

// Registered lists every module in r, built-ins included, sorted by phase and ID.
func (r *Registry) Registered() []Info {
	if r == nil {
		return Default().Registered()
	}
	return slices.Clone(r.registered)
}

// Extensions returns the modules in r that are not built in, sorted by phase
// and ID.
func (r *Registry) Extensions() []Control {
	if r == nil {
		return Default().Extensions()
	}
	return slices.Clone(r.extensions)
}

// registered is a module with a checked identity: its Info never calls the
// module again, so every reader sees the validated ID and phase even if the
// module would later answer differently or panic.
type registered struct {
	Control
	info Info
}

func (r registered) Info() Info { return r.info }
