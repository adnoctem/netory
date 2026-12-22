// Package cmd is respondr's Cobra command tree.
//
// respondr is a checker, not a service: every command makes one probe, prints
// at most a status or the addresses it found, and exits with a code from
// package check. There is no server, no configuration file and no state.
//
// Every failure the command tree itself detects - an unknown command or flag,
// a missing argument, a bad value - exits with check.ExitUsage, so that a
// mistyped health check never looks like an unhealthy service.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/adnoctem/netory/internal/respondr/check"
)

// Name is the command's name, in usage and in diagnostics.
const Name = "respondr"

// exitError carries a probe's exit code out of a RunE. Its message has
// already been sanitized by package check.
type exitError struct {
	code    int
	message string
}

func (e *exitError) Error() string { return e.message }

// streams are the context and the standard streams a command uses, passed in
// so that tests can run the command tree in process.
type streams struct {
	ctx    context.Context
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

// Run executes respondr with args - the arguments after the program name -
// and returns the process exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	root := newRootCommand(&streams{ctx: ctx, stdin: stdin, stdout: stdout, stderr: stderr})
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}

	var exit *exitError
	if errors.As(err, &exit) {
		if exit.message != "" {
			fmt.Fprintf(stderr, "%s: %s\n", Name, exit.message)
		}

		return exit.code
	}

	// Anything else came from Cobra or a flag value: the invocation is wrong.
	fmt.Fprintf(stderr, "%s: %v\n", Name, err)
	fmt.Fprintf(stderr, "Run '%s --help' for usage.\n", Name)

	return check.ExitUsage
}

// newRootCommand builds the `respondr` command tree.
func newRootCommand(s *streams) *cobra.Command {
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Static HTTP, TCP and DNS checks for health checks and scripts",
		Long: Name + " makes one HTTP request, one TCP connect or one name lookup, and reports the\n" +
			"result as an exit code: 0 success, 1 an answer that is not success, 2 invalid usage,\n" +
			"3 no answer. It writes no response body, sends no credentials and uses no proxy.",
		SilenceErrors:     true,
		SilenceUsage:      true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		Args:              cobra.ArbitraryArgs,
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return errors.New("a command is required: http, tcp, dns or version")
			}

			return fmt.Errorf("unknown command %q", args[0])
		},
	}

	cmd.AddCommand(
		newHTTPCommand(s),
		newTCPCommand(s),
		newDNSCommand(s),
		newVersionCommand(s),
	)

	return cmd
}

// timeoutFlag is a --timeout given in seconds, validated as it is parsed so
// that a bad value is a flag error like any other.
type timeoutFlag struct {
	text  string
	value time.Duration
}

func (f *timeoutFlag) String() string { return f.text }
func (f *timeoutFlag) Type() string   { return "seconds" }

func (f *timeoutFlag) Set(text string) error {
	value, err := check.ParseTimeout(text)
	if err != nil {
		return err
	}

	f.text, f.value = text, value

	return nil
}

// newTimeout returns a --timeout flag defaulting to def.
func newTimeout(def time.Duration) *timeoutFlag {
	return &timeoutFlag{text: strconv.FormatFloat(def.Seconds(), 'f', -1, 64), value: def}
}

// toExit converts a probe result into the error RunE returns.
func toExit(result check.Result) error {
	if result.Code == check.ExitOK {
		return nil
	}

	return &exitError{code: result.Code, message: result.Message}
}
