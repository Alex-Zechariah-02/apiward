// The native gateway's command line: the commands, their options, and the
// version command; run starts the gateway in native.go.

package gateway

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/admin"
	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/once"
	"github.com/Alex-Zechariah-02/apiward/internal/openapi"
	"github.com/Alex-Zechariah-02/apiward/internal/operator"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// VerifyUsage is the synopsis of the audit verify command.
const VerifyUsage = "apiward audit verify --jwks <key set file> <audit file>... (oldest first; rotated files sort by name)"

// nativeUsage is the usage text: the gateway's own commands, then the
// operator, policy and audit commands as their packages describe them.
func nativeUsage() string {
	lines := []string{
		"usage: apiward run --config <file>",
		"apiward version",
		"apiward health --config <file>",
		"apiward jwks --config <file>",
	}
	for _, c := range operator.Commands() {
		lines = append(lines, c.Usage())
	}
	lines = append(lines, openapi.ImportUsage, openapi.ExportUsage, openapi.ValidateUsage, VerifyUsage)
	return strings.Join(lines, "\n  ")
}

// commandOptions names the options of command, which reads a configuration
// file, or returns false for a command there is none of.
func commandOptions(command string) ([]string, bool) {
	options := []string{"config"}
	switch command {
	case "run", "health", "jwks":
		return options, true
	}
	c, known := operator.Find(command)
	for _, option := range c.Options {
		options = append(options, option.Name)
	}
	return options, known
}

// Main runs the native gateway command line with the default module set and
// returns the exit status.
func Main(args []string) int { return MainWith(args, nil) }

// MainWith runs the native gateway command line with modules as the module
// set; nil selects the default. Every diagnostic is a JSON log line on stderr;
// the usage text is printed as it is, after the line that says what was wrong.
func MainWith(args []string, modules *module.Registry) int {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	// Packages without a logger of their own report through the default.
	slog.SetDefault(logger)
	if len(args) == 0 {
		logger.Error("no command given")
		fmt.Fprintln(os.Stderr, nativeUsage())
		return exitFailed
	}
	command := args[0]
	switch command {
	case "policy":
		return openapi.CommandWith(args[1:], os.Stderr, PolicyLimits, modules)
	case "version":
		return printVersion(args[1:], modules, logger)
	case "help", "-h", "--help":
		// Asked for: the usage on standard output; it exits 0 only when written.
		if _, err := fmt.Println(nativeUsage()); err != nil {
			logger.Error("help not written", "error", err)
			return exitFailed
		}
		return 0
	}
	options, known := commandOptions(command)
	if !known {
		logger.Error("unknown command")
		fmt.Fprintln(os.Stderr, nativeUsage())
		return exitFailed
	}
	set := flag.NewFlagSet(command, flag.ContinueOnError)
	set.SetOutput(io.Discard)
	parsed := map[string]*once.Flag{}
	for _, name := range options {
		value := new(once.Flag)
		parsed[name] = value
		set.Var(value, name, "required "+name)
	}
	if err := set.Parse(args[1:]); err != nil || set.NArg() != 0 {
		logger.Error("invalid command line", "command", command, "argument_count", len(args)-1)
		fmt.Fprintln(os.Stderr, nativeUsage())
		return exitFailed
	}
	values := map[string]string{}
	for _, name := range options {
		if parsed[name].String() == "" {
			logger.Error("--"+name+" is required", "command", command)
			fmt.Fprintln(os.Stderr, nativeUsage())
			return exitFailed
		}
		values[name] = parsed[name].String()
	}
	switch command {
	case "run":
		return runNative(values["config"], modules, os.Stderr)
	case "health":
		return checkHealth(values["config"], logger)
	case "jwks":
		return printJWKS(values["config"], logger)
	}
	cfg, err := loadNativeConfig(values["config"])
	if err == nil {
		err = cfg.controller.Check()
	}
	if err == nil {
		_, err = pipeline.LoadVerifier(cfg.controller.JWT)
	}
	if err != nil {
		logger.Error("command refused", "command", command, "error", err)
		return exitFailed
	}
	code, err := operator.Run(command, operatorConfig(cfg), values)
	audit.Flush(lastLines)
	if err != nil {
		logger.Error("command failed", "command", command, "error", err)
		return exitFailed
	}
	return code
}

// printVersion runs the version command, which takes no options and reads no
// configuration.
func printVersion(args []string, modules *module.Registry, logger *slog.Logger) int {
	if len(args) != 0 {
		logger.Error("version takes no options", "argument_count", len(args))
		fmt.Fprintln(os.Stderr, nativeUsage())
		return exitFailed
	}
	if _, err := fmt.Print(admin.VersionTextFor(modules)); err != nil {
		logger.Error("version not written", "error", err)
		return exitFailed
	}
	return 0
}
