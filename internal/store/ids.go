// Transition ID namespaces: the ID is a change's retry identity, so each
// producer of transitions owns one first part that no other uses.

package store

import (
	"fmt"
	"strings"
)

// Namespace is the first part of the transition IDs of one producer. A
// caller-chosen publication ID holds no colon, so it is in no namespace.
type Namespace string

// The namespaces: Admin API changes, enrolment, password changes, the two
// established bases, the controller's own endings and the operator commands.
const (
	IDAdmin    Namespace = "admin"
	IDEnrol    Namespace = "enrol"
	IDPassword Namespace = "password"
	IDGenesis  Namespace = "genesis"
	IDRecovery Namespace = "recovery"
	IDExpiry   Namespace = "auto-expire"
	IDTimeout  Namespace = "auto-rollback"
	IDInstall  Namespace = "operator:install"
	IDIssue    Namespace = "operator:enrol"
	IDDisable  Namespace = "operator:disable"
	IDMigrate  Namespace = "operator:migrate"
	IDRestore  Namespace = "operator:restore"
	IDClock    Namespace = "operator-clock-reset"
)

// ID returns the transition ID of parts in the namespace, joined by colons.
func (n Namespace) ID(parts ...any) string {
	var id strings.Builder
	id.WriteString(string(n))
	for _, part := range parts {
		fmt.Fprintf(&id, ":%v", part)
	}
	return id.String()
}
