// The module registry: the controls registered at init, validated once, and
// the sorted lists the gateway reads from them.

package module

import (
	"cmp"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
)

var (
	mu       sync.RWMutex
	controls = map[string]Control{}
)

// Register adds a module. Call it from init. It panics on an invalid or
// duplicate ID, an unknown phase, or an ID that names another operation
// member, so a build with a conflicting module never starts.
func Register(c Control) {
	info := c.Info()
	switch {
	case !ValidID(info.ID):
		panic(fmt.Sprintf("module: invalid ID %q", info.ID))
	case info.Phase < Ingress || info.Phase > Validate:
		panic(fmt.Sprintf("module %s: invalid phase %d", info.ID, info.Phase))
	case reservedMember(info.ID):
		panic(fmt.Sprintf("module %s: the ID names an operation member", info.ID))
	}
	mu.Lock()
	defer mu.Unlock()
	if _, ok := controls[info.ID]; ok {
		panic(fmt.Sprintf("module %s: already registered", info.ID))
	}
	controls[info.ID] = registered{Control: c, info: info}
	extensions.Store(nil)
}

// registered is a module with the identity Register checked: its Info never
// calls the module again, so every reader sees the validated ID and phase
// even if the module would later answer differently or panic.
type registered struct {
	Control
	info Info
}

func (r registered) Info() Info { return r.info }

// Registered lists every registered module, built-ins included, sorted by
// phase and then ID.
func Registered() []Info {
	var out []Info
	for _, c := range sorted(true) {
		out = append(out, c.Info())
	}
	return out
}

// Extensions returns the registered modules that are not built in, sorted
// by phase and then ID: the ones whose checks the pipeline runs and whose
// policy members the gateway reads. The sorted list is kept until the next
// Register, so a policy decode reads it without the lock or a sort; each
// caller gets its own copy, so none can reorder the kept list.
func Extensions() []Control {
	if list := extensions.Load(); list != nil {
		return slices.Clone(*list)
	}
	// Built and stored under the read lock: Register clears the list under the
	// write lock, so a list built before a registration is never stored after it.
	mu.RLock()
	defer mu.RUnlock()
	if list := extensions.Load(); list != nil {
		return slices.Clone(*list)
	}
	list := collect(false)
	extensions.Store(&list)
	return slices.Clone(list)
}

// extensions holds Extensions' result; Register clears it.
var extensions atomic.Pointer[[]Control]

func sorted(withBuiltins bool) []Control {
	mu.RLock()
	defer mu.RUnlock()
	return collect(withBuiltins)
}

// collect is sorted for a caller that holds mu.
func collect(withBuiltins bool) []Control {
	var out []Control
	for id, c := range controls {
		if withBuiltins || !isBuiltin(id) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b Control) int {
		x, y := a.Info(), b.Info()
		return cmp.Or(cmp.Compare(x.Phase, y.Phase), cmp.Compare(x.ID, y.ID))
	})
	return out
}
