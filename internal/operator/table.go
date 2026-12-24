// The operator command table: the one list of the commands, their options and
// what each runs. The command line's usage, its options and Run read it.

package operator

import (
	"slices"
	"strings"
)

// Option is a required option of an operator command: its name and the
// placeholder the usage shows for its value.
type Option struct{ Name, Value string }

// Command is one operator command.
type Command struct {
	Name string
	// Options are the options besides --config, all required.
	Options []Option
	run     func(o *operatorContext, flags map[string]string) (int, error)
}

// Commands returns every operator command in the order the usage lists them,
// in a new slice each call.
func Commands() []Command {
	admin := Option{"admin", "<name>"}
	return []Command{
		{"install", []Option{admin}, runInstall},
		{"enrol", []Option{admin, {"permissions", "<list>"}}, runEnrol},
		{"disable", []Option{admin}, runDisable},
		{"migrate", nil, func(o *operatorContext, _ map[string]string) (int, error) { return runMigrate(o) }},
		{"backup", []Option{{"output", "<file>"}}, runBackup},
		{"restore", []Option{{"backup", "<file>"}}, runRestore},
		{"recover-clock", nil, func(o *operatorContext, _ map[string]string) (int, error) { return runRecoverClock(o) }},
	}
}

// Find returns the operator command of that name, or false when there is none.
func Find(name string) (Command, bool) {
	commands := Commands()
	i := slices.IndexFunc(commands, func(c Command) bool { return c.Name == name })
	if i < 0 {
		return Command{}, false
	}
	return commands[i], true
}

// Usage is the command's synopsis.
func (c Command) Usage() string {
	var usage strings.Builder
	usage.WriteString("apiward " + c.Name + " --config <file>")
	for _, option := range c.Options {
		usage.WriteString(" --" + option.Name + " " + option.Value)
	}
	return usage.String()
}
