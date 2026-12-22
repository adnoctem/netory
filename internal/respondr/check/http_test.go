package check

import (
	"context"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTLSServer starts an httptest TLS server that does not log the handshake
// failures the verification tests cause on purpose.
func newTLSServer(handler http.Handler) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()

	return server
}

// pool trusts the certificate of an httptest TLS server.
func pool(server *httptest.Server) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	return roots
}

// mustParse parses a URL the test built itself.
func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()

	target, err := ParseURL(raw)
	require.NoError(t, err)

	return target
}

// withHost rewrites the host of an httptest URL, keeping its port. httptest
// listens on 127.0.0.1, and "localhost" reaches the same listener under a
// different host name, which is what the cross-host tests need.
func withHost(t *testing.T, raw, host string) string {
	t.Helper()

	target, err := url.Parse(raw)
	require.NoError(t, err)
	target.Host = host + ":" + target.Port()

	return target.String()
}

func options() HTTPOptions {
	return HTTPOptions{Method: http.MethodGet, Timeout: 5 * time.Second, UserAgent: "respondr/test"}
}

func TestHTTPStatusMapsToExitCode(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   int
	}{
		{http.StatusOK, ExitOK},
		{http.StatusNoContent, ExitOK},
		{299, ExitOK},
		{http.StatusMovedPermanently, ExitRejected},
		{http.StatusNotFound, ExitRejected},
		{http.StatusServiceUnavailable, ExitRejected},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
			}))
			defer server.Close()

			result := HTTP(context.Background(), mustParse(t, server.URL), options())
			assert.Equal(t, tc.status, result.Status)
			assert.Equal(t, tc.code, result.Code)
		})
	}
}

func TestHTTPSVerifiesAgainstTheGivenRoots(t *testing.T) {
	server := newTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	opts := options()
	opts.RootCAs = pool(server)

	result := HTTP(context.Background(), mustParse(t, server.URL), opts)
	assert.Equal(t, ExitOK, result.Code, result.Message)
	assert.Equal(t, http.StatusOK, result.Status)
}

// Verification is not optional: a certificate the trust store does not
// vouch for is a failure with no status, never a 200 from an unknown server.
func TestHTTPSRejectsAnUntrustedCertificate(t *testing.T) {
	server := newTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	result := HTTP(context.Background(), mustParse(t, server.URL), options())
	assert.Equal(t, ExitFailure, result.Code)
	assert.Zero(t, result.Status)
	assert.Contains(t, result.Message, "TLS certificate verification failed")
}

// A certificate that is trusted but issued for another name fails too.
func TestHTTPSRejectsAHostnameMismatch(t *testing.T) {
	server := newTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	opts := options()
	opts.RootCAs = pool(server)

	// httptest's certificate names 127.0.0.1, ::1 and example.com, not
	// localhost.
	result := HTTP(context.Background(), mustParse(t, withHost(t, server.URL, "localhost")), opts)
	assert.Equal(t, ExitFailure, result.Code)
	assert.Zero(t, result.Status)
}

func TestHTTPSAgainstAPlainServerFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	result := HTTP(context.Background(), mustParse(t, strings.Replace(server.URL, "http:", "https:", 1)), options())
	assert.Equal(t, ExitFailure, result.Code)
	assert.Zero(t, result.Status)
	assert.Contains(t, result.Message, "HTTP response to HTTPS client")
}

func TestHTTPConnectionRefusedIsAFailure(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	address := server.URL
	server.Close()

	result := HTTP(context.Background(), mustParse(t, address+"/health?token=hunter2"), options())
	assert.Equal(t, ExitFailure, result.Code)
	assert.Zero(t, result.Status)
	assert.Contains(t, result.Message, "connection failed")
	assert.NotContains(t, result.Message, "hunter2")
	assert.NotContains(t, result.Message, "/health")
}

func TestHTTPTimeoutIsAFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()

	opts := options()
	opts.Timeout = 200 * time.Millisecond

	started := time.Now()
	result := HTTP(context.Background(), mustParse(t, server.URL+"?token=hunter2"), opts)

	assert.Equal(t, ExitFailure, result.Code)
	assert.Zero(t, result.Status)
	assert.Contains(t, result.Message, "no response within")
	assert.NotContains(t, result.Message, "hunter2")
	assert.Less(t, time.Since(started), 3*time.Second)
}

// The timeout is the total, not per hop: three hops that each fit in it
// still time out together.
func TestHTTPTimeoutCoversEveryRedirect(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)

		if r.URL.Path == "/3" {
			w.WriteHeader(http.StatusOK)

			return
		}

		next := map[string]string{"/": "/1", "/1": "/2", "/2": "/3"}[r.URL.Path]
		http.Redirect(w, r, server.URL+next, http.StatusFound)
	}))
	defer server.Close()

	opts := options()
	opts.FollowRedirects = true
	opts.Timeout = 400 * time.Millisecond

	result := HTTP(context.Background(), mustParse(t, server.URL), opts)
	assert.Equal(t, ExitFailure, result.Code)
	assert.Zero(t, result.Status)
}

func TestHTTPRedirectIsTheResultWithoutFollowing(t *testing.T) {
	var followed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			followed.Store(true)
			w.WriteHeader(http.StatusOK)

			return
		}

		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer server.Close()

	result := HTTP(context.Background(), mustParse(t, server.URL), options())
	assert.Equal(t, ExitRejected, result.Code)
	assert.Equal(t, http.StatusFound, result.Status)
	assert.False(t, followed.Load())
}

func TestHTTPFollowsRedirectsToTheSameHost(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			w.WriteHeader(http.StatusOK)

			return
		}

		http.Redirect(w, r, "/target", http.StatusMovedPermanently)
	}))
	defer server.Close()

	opts := options()
	opts.FollowRedirects = true

	result := HTTP(context.Background(), mustParse(t, server.URL), opts)
	assert.Equal(t, ExitOK, result.Code, result.Message)
	assert.Equal(t, http.StatusOK, result.Status)
}

// An http-to-https redirect on the same host changes the port, and is what a
// health endpoint behind a TLS-enforcing server answers with.
func TestHTTPFollowsAnUpgradeToHTTPSOnTheSameHost(t *testing.T) {
	secure := newTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer secure.Close()

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secure.URL+"/health", http.StatusMovedPermanently)
	}))
	defer plain.Close()

	opts := options()
	opts.FollowRedirects = true
	opts.RootCAs = pool(secure)

	result := HTTP(context.Background(), mustParse(t, plain.URL), opts)
	assert.Equal(t, ExitOK, result.Code, result.Message)
	assert.Equal(t, http.StatusOK, result.Status)
}

func TestHTTPRefusesARedirectToAnotherHost(t *testing.T) {
	var followed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed.Store(true)
			w.WriteHeader(http.StatusOK)

			return
		}

		http.Redirect(w, r, withHost(t, "http://"+r.Host, "localhost")+"/elsewhere", http.StatusFound)
	}))
	defer server.Close()

	opts := options()
	opts.FollowRedirects = true

	result := HTTP(context.Background(), mustParse(t, server.URL), opts)
	assert.Equal(t, ExitRejected, result.Code)
	assert.Equal(t, http.StatusFound, result.Status)
	assert.Contains(t, result.Message, "another host")
	assert.False(t, followed.Load())
}

func TestHTTPRefusesADowngradeFromHTTPS(t *testing.T) {
	var followed atomic.Bool
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer plain.Close()

	secure := newTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer secure.Close()

	opts := options()
	opts.FollowRedirects = true
	opts.RootCAs = pool(secure)

	result := HTTP(context.Background(), mustParse(t, secure.URL), opts)
	assert.Equal(t, ExitRejected, result.Code)
	assert.Equal(t, http.StatusFound, result.Status)
	assert.Contains(t, result.Message, "from https to http")
	assert.False(t, followed.Load())
}

func TestHTTPStopsAfterFiveRedirects(t *testing.T) {
	for _, tc := range []struct {
		redirects int
		code      int
		status    int
	}{
		{MaxRedirects, ExitOK, http.StatusOK},
		{MaxRedirects + 1, ExitRejected, http.StatusFound},
	} {
		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if int(requests.Add(1)) > tc.redirects {
				w.WriteHeader(http.StatusOK)

				return
			}

			http.Redirect(w, r, "/next", http.StatusFound)
		}))

		opts := options()
		opts.FollowRedirects = true

		result := HTTP(context.Background(), mustParse(t, server.URL), opts)
		server.Close()

		assert.Equal(t, tc.code, result.Code, "after %d redirects", tc.redirects)
		assert.Equal(t, tc.status, result.Status, "after %d redirects", tc.redirects)
		assert.LessOrEqual(t, int(requests.Load()), MaxRedirects+1)
	}
}

// No proxy, no credentials and no cookies: a health check reaches the service
// directly and carries nothing it could leak on the way.
func TestHTTPSendsNoCredentialsOrCookies(t *testing.T) {
	var (
		authorization atomic.Value
		cookie        atomic.Value
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "set-by-server"})
			http.Redirect(w, r, "/target", http.StatusFound)

			return
		}

		authorization.Store(r.Header.Get("Authorization"))
		cookie.Store(r.Header.Get("Cookie"))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	opts := options()
	opts.FollowRedirects = true

	result := HTTP(context.Background(), mustParse(t, server.URL), opts)
	require.Equal(t, ExitOK, result.Code, result.Message)
	assert.Empty(t, authorization.Load())
	assert.Empty(t, cookie.Load())
}

func TestTransportIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:3128")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")

	assert.Nil(t, newTransport(nil).Proxy)
}

func TestHTTPSendsTheMethodAndUserAgent(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		var seen, agent atomic.Value
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen.Store(r.Method)
			agent.Store(r.UserAgent())
			w.WriteHeader(http.StatusOK)
		}))

		opts := options()
		opts.Method = strings.ToLower(method)

		result := HTTP(context.Background(), mustParse(t, server.URL), opts)
		server.Close()

		assert.Equal(t, ExitOK, result.Code)
		assert.Equal(t, method, seen.Load())
		assert.Equal(t, "respondr/test", agent.Load())
	}
}

func TestHTTPRefusesOtherMethods(t *testing.T) {
	opts := options()
	opts.Method = http.MethodPost

	result := HTTP(context.Background(), mustParse(t, "http://127.0.0.1:1"), opts)
	assert.Equal(t, ExitUsage, result.Code)
	assert.Zero(t, result.Status)
}

func TestParseURL(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:3000/health",
		"https://example.com",
		"HTTPS://example.com/path?query=1",
		"http://[::1]:8080/",
	} {
		_, err := ParseURL(raw)
		assert.NoError(t, err, raw)
	}

	for raw, want := range map[string]string{
		"":                           "required",
		"ftp://example.com/":         "scheme",
		"example.com/health":         "scheme",
		"http:///health":             "no host",
		"http://:8080/":              "no host",
		"http:example.com":           "no host",
		"http://user@example.com/":   "user info",
		"http://user:pw@example.com": "user info",
		"http://example.com:0/":      "port",
		"http://example.com:70000/":  "port",
		"http://exa mple.com/":       "whitespace",
		"http://example.com/\n":      "whitespace",
		"http://[::1/":               "cannot be parsed",
	} {
		_, err := ParseURL(raw)
		if assert.Error(t, err, raw) {
			assert.Contains(t, err.Error(), want, raw)
		}
	}
}

// A refused URL is not repeated in the error: it may hold a credential.
func TestParseURLErrorsDoNotRepeatTheURL(t *testing.T) {
	for _, raw := range []string{
		"http://user:hunter2@example.com/",
		"ftp://example.com/?token=hunter2",
		"http://[hunter2/",
	} {
		_, err := ParseURL(raw)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "hunter2")
	}
}

func TestReadURL(t *testing.T) {
	for input, want := range map[string]string{
		"http://example.com/":     "http://example.com/",
		"http://example.com/\n":   "http://example.com/",
		"http://example.com/\r\n": "http://example.com/",
	} {
		got, err := ReadURL(strings.NewReader(input))
		require.NoError(t, err, input)
		assert.Equal(t, want, got)
	}

	for input, want := range map[string]string{
		"":                                 "no URL",
		"\n":                               "no URL",
		"http://a/\nhttp://b/\n":           "more than one line",
		"http://a/\n\n":                    "more than one line",
		strings.Repeat("a", maxURLBytes+1): "more than",
	} {
		_, err := ReadURL(strings.NewReader(input))
		if assert.Error(t, err) {
			assert.Contains(t, err.Error(), want)
		}
	}
}

func TestScrubRemovesQuotedValuesAndURLs(t *testing.T) {
	got := scrub(`failed to parse Location header "http://h/?token=a": parse "http://h/?token=a": bad, see https://x/?t=b`)
	assert.NotContains(t, got, "token")
	assert.NotContains(t, got, "t=b")
	assert.Contains(t, got, "failed to parse Location header")
}

func TestParseTimeout(t *testing.T) {
	for input, want := range map[string]time.Duration{
		"10":   10 * time.Second,
		"0.5":  500 * time.Millisecond,
		"3600": time.Hour,
	} {
		got, err := ParseTimeout(input)
		require.NoError(t, err, input)
		assert.Equal(t, want, got)
	}

	for _, input := range []string{"", "0", "-1", "3601", "NaN", "Inf", "1s", "ten", "1e-12"} {
		_, err := ParseTimeout(input)
		assert.Error(t, err, input)
	}
}
