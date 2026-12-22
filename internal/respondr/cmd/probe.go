package cmd

import (
	"fmt"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/adnoctem/netory/internal/respondr/check"
	"github.com/adnoctem/netory/pkg/stamp"
)

// newHTTPCommand builds `respondr http`.
func newHTTPCommand(s *streams) *cobra.Command {
	var (
		method          string
		followRedirects bool
		limit           = newTimeout(check.DefaultHTTPTimeout)
	)

	cmd := &cobra.Command{
		Use:   "http [--timeout SECONDS] [--follow-redirects] [--method GET|HEAD] URL",
		Short: "Send one HTTP request and report its status",
		Long: "Sends one request to URL and prints the final status code, three digits and a newline,\n" +
			"whenever a response arrived. URL may be '-' to read exactly one URL from stdin, which keeps\n" +
			"it out of the process arguments.\n\n" +
			"Exit status: 0 for 2xx, 1 for any other status, 2 for invalid usage or URL, 3 when no\n" +
			"response arrived - a transport, TLS or timeout failure.\n\n" +
			"TLS certificates are always verified against the system trust store. Proxy environment\n" +
			"variables are ignored, and no credentials or cookies are sent. With --follow-redirects at\n" +
			"most 5 redirects are followed, only to the same host and never from https to http;\n" +
			"without it, a 3xx status is the result.",
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			raw := args[0]
			if raw == "-" {
				var err error
				if raw, err = check.ReadURL(s.stdin); err != nil {
					return &exitError{code: check.ExitUsage, message: "http: " + err.Error()}
				}
			}

			target, err := check.ParseURL(raw)
			if err != nil {
				return &exitError{code: check.ExitUsage, message: "http: " + err.Error()}
			}

			result := check.HTTP(s.ctx, target, check.HTTPOptions{
				Method:          method,
				Timeout:         limit.value,
				FollowRedirects: followRedirects,
				UserAgent:       Name + "/" + stamp.Version,
			})

			if result.Status != 0 {
				fmt.Fprintf(s.stdout, "%03d\n", result.Status)
			}

			return toExit(prefix("http", result.Result))
		},
	}

	cmd.Flags().Var(limit, "timeout", "total seconds allowed for the request, redirects included")
	cmd.Flags().StringVar(&method, "method", http.MethodGet, "request method: GET or HEAD")
	cmd.Flags().BoolVar(&followRedirects, "follow-redirects", false,
		fmt.Sprintf("follow up to %d redirects to the same host, never from https to http", check.MaxRedirects))

	return cmd
}

// newTCPCommand builds `respondr tcp`.
func newTCPCommand(s *streams) *cobra.Command {
	limit := newTimeout(check.DefaultTCPTimeout)

	cmd := &cobra.Command{
		Use:   "tcp [--timeout SECONDS] HOST:PORT",
		Short: "Open one TCP connection",
		Long: "Opens one TCP connection to HOST:PORT and closes it without writing anything.\n\n" +
			"Exit status: 0 connected, 2 invalid usage, 3 the connection failed or timed out.",
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return toExit(prefix("tcp", check.TCP(s.ctx, args[0], limit.value)))
		},
	}

	cmd.Flags().Var(limit, "timeout", "seconds allowed for the connection, the name lookup included")

	return cmd
}

// newDNSCommand builds `respondr dns`.
func newDNSCommand(s *streams) *cobra.Command {
	limit := newTimeout(check.DefaultDNSTimeout)

	cmd := &cobra.Command{
		Use:   "dns [--timeout SECONDS] NAME",
		Short: "Resolve a name and print its addresses",
		Long: "Resolves NAME with Go's own resolver - /etc/hosts, /etc/resolv.conf and\n" +
			"/etc/nsswitch.conf, without libc - and prints each unique address on its own line.\n\n" +
			"Exit status: 0 resolved, 1 no addresses, 2 invalid usage, 3 the resolver failed or timed out.",
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return toExit(prefix("dns", check.DNS(s.ctx, check.GoResolver(), args[0], limit.value, s.stdout)))
		},
	}

	cmd.Flags().Var(limit, "timeout", "seconds allowed for the lookup")

	return cmd
}

// prefix names the command a diagnostic came from.
func prefix(command string, result check.Result) check.Result {
	if result.Message != "" {
		result.Message = command + ": " + result.Message
	}

	return result
}
