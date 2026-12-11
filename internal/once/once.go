// Package once provides a command-line flag value that may be given only
// once, so a command line cannot name a setting twice and leave a reader to
// guess which value counts.
package once

import "errors"

// Flag is a flag.Value that refuses a second Set.
type Flag struct {
	value string
	set   bool
}

// String returns the value given, or "" before any or on a nil Flag.
func (f *Flag) String() string {
	if f == nil {
		return ""
	}
	return f.value
}

// Set keeps value, or fails when the flag was already given.
func (f *Flag) Set(value string) error {
	if f.set {
		return errors.New("given more than once")
	}
	f.value, f.set = value, true
	return nil
}
