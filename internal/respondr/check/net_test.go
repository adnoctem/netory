package check

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTCPConnectsToAListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			_ = conn.Close()
		}
	}()

	result := TCP(context.Background(), listener.Addr().String(), time.Second)
	assert.Equal(t, ExitOK, result.Code, result.Message)
}

func TestTCPRefusedIsAFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	result := TCP(context.Background(), address, time.Second)
	assert.Equal(t, ExitFailure, result.Code)
	assert.Contains(t, result.Message, "connection failed")
}

func TestTCPInvalidAddressIsUsage(t *testing.T) {
	for _, address := range []string{"", "localhost", ":80", "localhost:", "localhost:0", "localhost:65536", "localhost:http", "::1:80"} {
		result := TCP(context.Background(), address, time.Second)
		assert.Equal(t, ExitUsage, result.Code, address)
	}
}

func TestTCPAcceptsBracketedIPv6(t *testing.T) {
	address, err := ParseAddress("[::1]:443")
	require.NoError(t, err)
	assert.Equal(t, "[::1]:443", address)
}

// fakeResolver answers a lookup without a DNS server.
type fakeResolver struct {
	addresses []netip.Addr
	err       error
	wait      bool
}

func (f fakeResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	if f.wait {
		<-ctx.Done()

		return nil, ctx.Err()
	}

	return f.addresses, f.err
}

func TestDNSPrintsUniqueAddressesInOrder(t *testing.T) {
	resolver := fakeResolver{addresses: []netip.Addr{
		netip.MustParseAddr("192.0.2.2"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("::ffff:192.0.2.2"),
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8::1"),
	}}

	var out bytes.Buffer
	result := DNS(context.Background(), resolver, "service.example", time.Second, &out)
	assert.Equal(t, ExitOK, result.Code)
	assert.Equal(t, "192.0.2.2\n2001:db8::1\n192.0.2.1\n", out.String())
}

func TestDNSNotFoundIsRejected(t *testing.T) {
	for _, resolver := range []fakeResolver{
		{err: &net.DNSError{Err: "no such host", Name: "missing.example", IsNotFound: true}},
		{addresses: nil},
	} {
		var out bytes.Buffer
		result := DNS(context.Background(), resolver, "missing.example", time.Second, &out)
		assert.Equal(t, ExitRejected, result.Code)
		assert.Empty(t, out.String())
	}
}

func TestDNSResolverFailureIsAFailure(t *testing.T) {
	for _, resolver := range []fakeResolver{
		{err: &net.DNSError{Err: "server misbehaving", Name: "x.example", IsTemporary: true}},
		{err: &net.DNSError{Err: "i/o timeout", Name: "x.example", IsTimeout: true}},
		{err: errors.New("unexpected")},
		{wait: true},
	} {
		var out bytes.Buffer
		result := DNS(context.Background(), resolver, "x.example", 50*time.Millisecond, &out)
		assert.Equal(t, ExitFailure, result.Code, result.Message)
		assert.Empty(t, out.String())
	}
}

func TestDNSInvalidNameIsUsage(t *testing.T) {
	for _, name := range []string{"", "two words", "http://example.com/", string(make([]byte, maxNameLength+1))} {
		var out bytes.Buffer
		result := DNS(context.Background(), fakeResolver{}, name, time.Second, &out)
		assert.Equal(t, ExitUsage, result.Code, name)
	}
}

// The real resolver, on input that needs no DNS server: an IP literal comes
// back as itself.
func TestDNSGoResolverAnswersAnIPLiteral(t *testing.T) {
	var out bytes.Buffer
	result := DNS(context.Background(), GoResolver(), "127.0.0.1", time.Second, &out)
	assert.Equal(t, ExitOK, result.Code, result.Message)
	assert.Equal(t, "127.0.0.1\n", out.String())
}
