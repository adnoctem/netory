// Package check holds respondr's three probes: one HTTP request, one TCP
// connect and one name lookup.
//
// Each probe returns a Result carrying the process exit code it maps to. The
// codes are a contract shared with libsh's lib::net::http_probe, which falls
// back to curl when respondr is absent and has to give the same answer either
// way, so they are constants here rather than decided by the command tree.
package check

import (
	"fmt"
	"strconv"
	"time"
)

// Exit codes. A caller tells "the target answered, but not with success" (1)
// from "the target could not be reached" (3), and both from "the check itself
// was written wrong" (2), which is never worth retrying.
const (
	ExitOK       = 0
	ExitRejected = 1
	ExitUsage    = 2
	ExitFailure  = 3
)

// MaxTimeout bounds --timeout. A health check that may wait an hour is a hung
// container that reports nothing, so a value past this is a mistake rather
// than a preference.
const MaxTimeout = time.Hour

// Result is the outcome of one probe.
type Result struct {
	// Code is the process exit code.
	Code int

	// Message is a diagnostic for stderr, empty on success. It never contains
	// a query string, user info or a response body.
	Message string
}

// usage returns a Result for a check that was invoked wrongly.
func usage(format string, args ...any) Result {
	return Result{Code: ExitUsage, Message: fmt.Sprintf(format, args...)}
}

// failure returns a Result for a target that could not be reached.
func failure(format string, args ...any) Result {
	return Result{Code: ExitFailure, Message: fmt.Sprintf(format, args...)}
}

// ParseTimeout parses a timeout given in seconds.
//
// Seconds rather than a Go duration string, because the caller is a shell
// function that also drives curl's --max-time, and both must accept the same
// value. Fractions are accepted; zero, negative and non-finite values are not,
// since a zero timeout would mean either "fail at once" or "wait forever"
// depending on which client read it.
func ParseTimeout(value string) (time.Duration, error) {
	seconds, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0, fmt.Errorf("timeout %q is not a number of seconds", value)
	}

	// The comparison is also false for NaN, which is why it is written this
	// way round.
	if !(seconds > 0) || seconds > MaxTimeout.Seconds() {
		return 0, fmt.Errorf("timeout must be more than 0 and at most %.0f seconds", MaxTimeout.Seconds())
	}

	// A value too small to be a whole nanosecond would round to zero, which
	// net/http reads as "no timeout".
	timeout := time.Duration(seconds * float64(time.Second))
	if timeout <= 0 {
		return 0, fmt.Errorf("timeout %q is too small", value)
	}

	return timeout, nil
}
