package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/adnoctem/netory/pkg/stamp"
)

// newVersionCommand builds `respondr version`.
func newVersionCommand(s *streams) *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			stamps := stamp.New()

			if asJSON {
				encoder := json.NewEncoder(s.stdout)
				encoder.SetIndent("", "  ")

				return encoder.Encode(map[string]any{"cli": stamps})
			}

			fmt.Fprintf(s.stdout, "%s %s\n", Name, stamps.Version)
			fmt.Fprintf(s.stdout, "  commit:    %s (%s)\n", stamps.CommitSHA, stamps.Branch)
			fmt.Fprintf(s.stdout, "  built:     %s\n", stamps.BuildDate)
			fmt.Fprintf(s.stdout, "  go:        %s\n", stamps.GoVersion)
			fmt.Fprintf(s.stdout, "  platform:  %s\n", stamps.Platform)

			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "print output as JSON")

	return cmd
}
