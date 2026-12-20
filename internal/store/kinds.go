// Transition kinds: the family each stored kind belongs to and whether a
// committed one needs a publication receipt.

package store

import (
	"maps"
	"slices"
)

// Family names the feature that owns a transition kind: the confirmed policy
// activation lifecycle (the cpa kinds) or a temporary policy override (the
// tpo kinds).
type Family int

const (
	FamilyNone Family = iota
	FamilyActivation
	FamilyOverride
)

// kindEntry records one stored kind's family and whether a committed
// transition of that kind changes what the runtime serves without producing
// a revision, so a crash before its publication receipt must not lose it.
type kindEntry struct {
	family    Family
	republish bool
}

// kinds returns a fresh kind table, the one classification of every Kind
// constant: its family and its republish flag. A function, not a variable,
// so no caller shares or corrupts another's copy.
func kinds() map[string]kindEntry {
	return map[string]kindEntry{
		KindGenesis:        {FamilyNone, false},
		KindRecovery:       {FamilyNone, false},
		KindActivate:       {FamilyActivation, false},
		KindConfirm:        {FamilyActivation, false},
		KindRollback:       {FamilyActivation, false},
		KindTimeout:        {FamilyActivation, false},
		KindCreate:         {FamilyOverride, true},
		KindRevoke:         {FamilyOverride, true},
		KindExpire:         {FamilyOverride, true},
		KindStage:          {FamilyNone, false},
		KindWithdraw:       {FamilyNone, false},
		KindEnrol:          {FamilyNone, false},
		KindPassword:       {FamilyNone, false},
		KindAccountBlock:   {FamilyNone, true},
		KindAccountUnblock: {FamilyNone, true},
		KindAddressBlock:   {FamilyNone, true},
		KindAddressUnblock: {FamilyNone, true},
		KindReload:         {FamilyNone, true},
		KindClockReset:     {FamilyNone, false},
		KindInstall:        {FamilyNone, false},
		KindMigrate:        {FamilyNone, false},
		KindRestore:        {FamilyNone, false},
		KindDisable:        {FamilyNone, false},
		KindOperatorEnrol:  {FamilyNone, false},
		KindPublish:        {FamilyNone, false},
	}
}

// republish returns the sorted kinds whose committed, unpublished transitions
// still change the served policy: the query arguments of Unpublished.
func republish() []string {
	table := kinds()
	list := make([]string, 0, len(table))
	for kind, entry := range table {
		if entry.republish {
			list = append(list, kind)
		}
	}
	slices.Sort(list)
	return list
}

// KindFamily returns the family of a stored transition kind, or false for a
// kind the store does not name.
func KindFamily(kind string) (Family, bool) {
	entry, ok := kinds()[kind]
	return entry.family, ok
}

// Kinds returns the sorted names of every transition kind the store records.
func Kinds() []string {
	list := slices.Collect(maps.Keys(kinds()))
	slices.Sort(list)
	return list
}
