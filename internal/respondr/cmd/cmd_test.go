package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// run executes the command tree in process and returns its exit code and
// output.
func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, strings.NewReader(stdin), &stdout, &stderr)

	return code, stdout.String(), stderr.String()
}

// statusServer answers every request with status and a body that must never
// reach stdout.
func statusServer(t *testing.T, status int) *httptest.Server {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Secret-Header", "header-value")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "response-body")
	}))
	t.Cleanup(server.Close)

	return server
}

func TestHTTPPrintsOnlyTheStatus(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   int
	}{
		{http.StatusOK, 0},
		{http.StatusAccepted, 0},
		{http.StatusFound, 1},
		{http.StatusNotFound, 1},
		{http.StatusInternalServerError, 1},
	} {
		server := statusServer(t, tc.status)

		code, stdout, stderr := run(t, "", "http", server.URL+"/health")
		assert.Equal(t, tc.code, code, stderr)
		assert.Equal(t, fmt.Sprintf("%d\n", tc.status), stdout)
		assert.NotContains(t, stdout+stderr, "response-body")
		assert.NotContains(t, stdout+stderr, "header-value")

		if tc.code == 0 {
			assert.Empty(t, stderr)
		}
	}
}

// A refused redirect still prints the status it stopped at: a response
// arrived, and the caller reports it.
func TestHTTPRefusedRedirectPrintsTheStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(r.Host)
		http.Redirect(w, r, "http://localhost:"+port+"/", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(server.Close)

	code, stdout, stderr := run(t, "", "http", "--follow-redirects", server.URL)
	assert.Equal(t, 1, code)
	assert.Equal(t, "307\n", stdout)
	assert.Contains(t, stderr, "another host")
}

func TestHTTPFollowsRedirectsOnlyWhenAsked(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)

			return
		}

		http.Redirect(w, r, "/health", http.StatusFound)
	}))
	t.Cleanup(server.Close)

	code, stdout, _ := run(t, "", "http", server.URL)
	assert.Equal(t, 1, code)
	assert.Equal(t, "302\n", stdout)

	code, stdout, _ = run(t, "", "http", "--follow-redirects", server.URL)
	assert.Equal(t, 0, code)
	assert.Equal(t, "200\n", stdout)
}

func TestHTTPHead(t *testing.T) {
	var method string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	code, stdout, _ := run(t, "", "http", "--method", "HEAD", server.URL)
	assert.Equal(t, 0, code)
	assert.Equal(t, "204\n", stdout)
	assert.Equal(t, http.MethodHead, method)
}

func TestHTTPReadsTheURLFromStdin(t *testing.T) {
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	code, stdout, stderr := run(t, server.URL+"/health?token=hunter2\n", "http", "-")
	assert.Equal(t, 0, code, stderr)
	assert.Equal(t, "200\n", stdout)
	assert.Equal(t, "token=hunter2", query)
}

// Exit 3, and nothing on stdout, when no response arrived. The diagnostic
// names the host but not the path or the query.
func TestHTTPTransportFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	code, stdout, stderr := run(t, "", "http", "--timeout", "2", "http://"+address+"/private?token=hunter2")
	assert.Equal(t, 3, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, address)
	assert.NotContains(t, stderr, "hunter2")
	assert.NotContains(t, stderr, "private")
}

func TestHTTPTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)

	code, stdout, stderr := run(t, "", "http", "--timeout", "0.2", server.URL)
	assert.Equal(t, 3, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "no response within")
}

// There is no way to turn verification off: the command builds its client
// with the system trust store, which does not hold httptest's certificate.
func TestHTTPSVerificationIsAlwaysOn(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	code, stdout, stderr := run(t, "", "http", server.URL)
	assert.Equal(t, 3, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "TLS certificate verification failed")

	for _, flag := range []string{"--insecure", "-k", "--no-verify"} {
		code, _, _ := run(t, "", "http", flag, server.URL)
		assert.Equal(t, 2, code, flag)
	}
}

func TestHTTPUsageErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		stdin string
		args  []string
	}{
		"no URL":           {args: []string{"http"}},
		"two URLs":         {args: []string{"http", "http://a/", "http://b/"}},
		"bad scheme":       {args: []string{"http", "ftp://example.com/"}},
		"no host":          {args: []string{"http", "http:///health"}},
		"user info":        {args: []string{"http", "http://user:hunter2@example.com/"}},
		"bad method":       {args: []string{"http", "--method", "POST", "http://example.com/"}},
		"zero timeout":     {args: []string{"http", "--timeout", "0", "http://example.com/"}},
		"duration timeout": {args: []string{"http", "--timeout", "10s", "http://example.com/"}},
		"unknown flag":     {args: []string{"http", "--proxy", "http://p/", "http://example.com/"}},
		"empty stdin":      {args: []string{"http", "-"}},
		"two stdin lines":  {stdin: "http://a/\nhttp://b/\n", args: []string{"http", "-"}},
		"bad stdin URL":    {stdin: "ftp://a/?token=hunter2\n", args: []string{"http", "-"}},
	} {
		code, stdout, stderr := run(t, tc.stdin, tc.args...)
		assert.Equal(t, 2, code, name)
		assert.Empty(t, stdout, name)
		assert.NotEmpty(t, stderr, name)
		assert.NotContains(t, stderr, "hunter2", name)
	}
}

func TestTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			_ = conn.Close()
		}
	}()

	code, stdout, stderr := run(t, "", "tcp", listener.Addr().String())
	assert.Equal(t, 0, code, stderr)
	assert.Empty(t, stdout)
	assert.Empty(t, stderr)

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := closed.Addr().String()
	require.NoError(t, closed.Close())

	code, stdout, stderr = run(t, "", "tcp", "--timeout", "1", address)
	assert.Equal(t, 3, code)
	assert.Empty(t, stdout)
	assert.NotEmpty(t, stderr)

	for _, args := range [][]string{{"tcp"}, {"tcp", "localhost"}, {"tcp", "--timeout", "-1", address}} {
		code, _, _ := run(t, "", args...)
		assert.Equal(t, 2, code, args)
	}
}

func TestDNS(t *testing.T) {
	code, stdout, stderr := run(t, "", "dns", "127.0.0.1")
	assert.Equal(t, 0, code, stderr)
	assert.Equal(t, "127.0.0.1\n", stdout)

	for _, args := range [][]string{{"dns"}, {"dns", "a", "b"}, {"dns", "two words"}, {"dns", "--timeout", "x", "a"}} {
		code, _, _ := run(t, "", args...)
		assert.Equal(t, 2, code, args)
	}
}

func TestVersion(t *testing.T) {
	code, stdout, _ := run(t, "", "version")
	assert.Equal(t, 0, code)
	assert.True(t, strings.HasPrefix(stdout, Name+" "), stdout)

	code, stdout, _ = run(t, "", "version", "--json")
	assert.Equal(t, 0, code)

	var payload map[string]map[string]string
	require.NoError(t, json.Unmarshal([]byte(stdout), &payload))
	assert.NotEmpty(t, payload["cli"]["version"])
}

func TestRootUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"--bogus"}, {"completion", "bash"}} {
		code, stdout, stderr := run(t, "", args...)
		assert.Equal(t, 2, code, args)
		assert.Empty(t, stdout, args)
		assert.NotEmpty(t, stderr, args)
	}
}
