// Command respondr is a static HTTP, TCP and DNS checker.
//
// This is a thin entrypoint: the command tree lives in internal/respondr/cmd
// and the probes in internal/respondr/check.
package main

import (
	"context"
	"os"

	"github.com/adnoctem/netory/internal/respondr/cmd"

	// Imported for its link-time variables, which Bazel's x_defs populate.
	_ "github.com/adnoctem/netory/pkg/stamp"
)

func main() {
	os.Exit(cmd.Run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
