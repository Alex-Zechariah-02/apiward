// Transition kinds: the one table of what each stored kind means, and the
// questions the gateway asks of it.

package store

import "slices"

// Family names the feature that owns a transition kind: the confirmed policy
// activation lifecycle (the cpa kinds) or a temporary policy override (the
// tpo kinds).
type Family int

const (
	FamilyNone Family = iota
	FamilyActivation
	FamilyOverride
)

// kindEntry is everything the gateway derives from a stored kind. The rows of
// kinds are unkeyed, so a new field does not compile until every kind has it.
type kindEntry struct {
	family Family
	// republish: a committed transition changes what the runtime serves
	// without producing a revision, so a crash before its publication receipt
	// must not lose it.
	republish bool
	// disposition is how the kind ends a provisional base; empty: it ends none.
	disposition string
	// event is the audit kind of a committed transition; empty: the generic
	// event, by whether it produced a revision.
	event string
	// server: the gateway names the transition itself, so a refusal is not
	// stored under its identity.
	server bool
	// policy: a committed transition decides which generation is served.
	policy bool
}

// kinds returns a fresh kind table, the one classification of every Kind
// constant. A function, not a variable, so no caller shares or corrupts
// another's copy.
func kinds() map[string]kindEntry {
	return map[string]kindEntry{
		KindGenesis:        {FamilyNone, false, "", "", true, true},
		KindRecovery:       {FamilyNone, false, "", "", true, true},
		KindActivate:       {FamilyActivation, false, "", "cpa.activated", false, true},
		KindConfirm:        {FamilyActivation, false, DispositionConfirmed, "cpa.confirmed", false, true},
		KindRollback:       {FamilyActivation, false, DispositionRolledBack, "cpa.rolled_back", false, true},
		KindTimeout:        {FamilyActivation, false, DispositionTimedOut, "cpa.timed_out", true, true},
		KindCreate:         {FamilyOverride, true, "", "tpo.created", false, true},
		KindRevoke:         {FamilyOverride, true, "", "tpo.revoked", false, true},
		KindExpire:         {FamilyOverride, true, "", "tpo.expired", true, true},
		KindStage:          {FamilyNone, false, "", "", false, false},
		KindWithdraw:       {FamilyNone, false, "", "", false, false},
		KindEnrol:          {FamilyNone, false, "", "", true, false},
		KindPassword:       {FamilyNone, false, "", "", false, false},
		KindAccountBlock:   {FamilyNone, true, "", KindAccountBlock, false, false},
		KindAccountUnblock: {FamilyNone, true, "", KindAccountUnblock, false, false},
		KindAddressBlock:   {FamilyNone, true, "", KindAddressBlock, false, false},
		KindAddressUnblock: {FamilyNone, true, "", KindAddressUnblock, false, false},
		KindReload:         {FamilyNone, true, "", KindReload, false, false},
		KindClockReset:     {FamilyNone, false, DispositionTimedOut, KindClockReset, false, false},
		KindInstall:        {FamilyNone, false, "", "", false, false},
		KindMigrate:        {FamilyNone, false, "", "", false, false},
		KindRestore:        {FamilyNone, false, "", "", false, false},
		KindDisable:        {FamilyNone, false, "", "", false, false},
		KindOperatorEnrol:  {FamilyNone, false, "", "", false, false},
		KindPublish:        {FamilyNone, false, "", "", false, true},
	}
}

// chosen returns the sorted kinds whose entry keep accepts.
func chosen(keep func(kindEntry) bool) []string {
	table := kinds()
	list := make([]string, 0, len(table))
	for kind, entry := range table {
		if keep(entry) {
			list = append(list, kind)
		}
	}
	slices.Sort(list)
	return list
}

// republish returns the sorted kinds whose committed, unpublished transitions
// still change the served policy: the query arguments of Unpublished.
func republish() []string {
	return chosen(func(entry kindEntry) bool { return entry.republish })
}

// PolicyKinds returns the sorted kinds whose committed transitions decide
// which generation is served.
func PolicyKinds() []string {
	return chosen(func(entry kindEntry) bool { return entry.policy })
}

// KindEvent is the audit kind of a committed transition of kind; empty when
// the kind has none of its own.
func KindEvent(kind string) string { return kinds()[kind].event }

// ServerKind reports whether the gateway names the transitions of kind
// itself, so that one refused attempt must not take the identity.
func ServerKind(kind string) bool { return kinds()[kind].server }

// KindFamily returns the family of a stored transition kind, or false for a
// kind the store does not name.
func KindFamily(kind string) (Family, bool) {
	entry, ok := kinds()[kind]
	return entry.family, ok
}

// Disposition is the final disposition that a transition of kind gives the
// provisional base it ends; empty when the kind ends none.
func Disposition(kind string) string { return kinds()[kind].disposition }

// Kinds returns the sorted names of every transition kind the store records.
func Kinds() []string {
	return chosen(func(kindEntry) bool { return true })
}
