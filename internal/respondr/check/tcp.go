package check

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// DefaultTCPTimeout is the default time allowed for a TCP connect, the name
// lookup included.
const DefaultTCPTimeout = 5 * time.Second

// ParseAddress validates a HOST:PORT argument. The port has to be numeric: a
// service name would make the result depend on /etc/services, which a minimal
// image does not have.
func ParseAddress(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", errors.New("the address must be HOST:PORT, with an IPv6 host in brackets")
	}

	if host == "" {
		return "", errors.New("the address has no host")
	}

	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.New("the port must be a number between 1 and 65535")
	}

	return net.JoinHostPort(host, port), nil
}

// TCP opens one TCP connection to address and closes it at once. Nothing is
// written to the connection.
func TCP(ctx context.Context, address string, timeout time.Duration) Result {
	if timeout <= 0 {
		return usage("timeout must be more than 0")
	}

	address, err := ParseAddress(address)
	if err != nil {
		return usage("%v", err)
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}

	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return failure("%s: %s", address, describeDial(err, timeout))
	}

	_ = conn.Close()

	return Result{Code: ExitOK}
}

// describeDial turns a dial error into a diagnostic.
func describeDial(err error, timeout time.Duration) string {
	var (
		netErr net.Error
		dnsErr *net.DNSError
		opErr  *net.OpError
	)

	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Sprintf("no connection within %s", timeout)
	case errors.As(err, &dnsErr):
		return "cannot resolve the host: " + dnsErr.Err
	case errors.As(err, &opErr):
		return "connection failed: " + opErr.Err.Error()
	default:
		return "connection failed: " + err.Error()
	}
}
