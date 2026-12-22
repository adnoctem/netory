package check

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// DefaultDNSTimeout is the default time allowed for a lookup.
const DefaultDNSTimeout = 5 * time.Second

// maxNameLength is the longest name DNS can carry in text form.
const maxNameLength = 253

// Resolver is the part of *net.Resolver a lookup needs, so that tests can
// stand in for a DNS server.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// GoResolver returns Go's own resolver, which reads /etc/hosts,
// /etc/resolv.conf and /etc/nsswitch.conf itself. PreferGo makes that true
// even in a build with cgo, so the answer never depends on which libc the
// image carries - and the release build has no cgo to begin with.
func GoResolver() Resolver {
	return &net.Resolver{PreferGo: true}
}

// ParseName validates a NAME argument. It accepts host names and IP
// literals; anything with whitespace, a slash or a scheme is a URL or a typo.
func ParseName(name string) (string, error) {
	switch {
	case name == "":
		return "", errors.New("a name is required")
	case len(name) > maxNameLength:
		return "", fmt.Errorf("the name is longer than %d characters", maxNameLength)
	case strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r == 0x7f || r == '/' }):
		return "", errors.New("the name contains whitespace, control characters or a slash")
	}

	return name, nil
}

// DNS resolves name and writes each unique address to out, one per line, in
// the order the resolver returned them.
func DNS(ctx context.Context, resolver Resolver, name string, timeout time.Duration, out io.Writer) Result {
	if timeout <= 0 {
		return usage("timeout must be more than 0")
	}

	name, err := ParseName(name)
	if err != nil {
		return usage("%v", err)
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addresses, err := resolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		var dnsErr *net.DNSError

		switch {
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			return Result{Code: ExitRejected, Message: name + ": no addresses"}
		case errors.Is(err, context.DeadlineExceeded), errors.As(err, &dnsErr) && dnsErr.IsTimeout:
			return failure("%s: no answer within %s", name, timeout)
		case errors.As(err, &dnsErr):
			return failure("%s: lookup failed: %s", name, dnsErr.Err)
		default:
			return failure("%s: lookup failed: %v", name, err)
		}
	}

	seen := make(map[netip.Addr]bool, len(addresses))
	unique := make([]netip.Addr, 0, len(addresses))

	for _, address := range addresses {
		// An IPv4 address can come back in its IPv6-mapped form from one
		// source and plain from another; it is the same address.
		address = address.Unmap()
		if seen[address] {
			continue
		}

		seen[address] = true
		unique = append(unique, address)
	}

	if len(unique) == 0 {
		return Result{Code: ExitRejected, Message: name + ": no addresses"}
	}

	for _, address := range unique {
		if _, err := fmt.Fprintln(out, address); err != nil {
			return failure("%s: cannot write the addresses: %v", name, err)
		}
	}

	return Result{Code: ExitOK}
}
