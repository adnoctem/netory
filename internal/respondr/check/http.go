package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultHTTPTimeout is the default total time for a request, every
	// redirect included.
	DefaultHTTPTimeout = 10 * time.Second

	// MaxRedirects is how many redirects --follow-redirects follows.
	MaxRedirects = 5

	// maxURLBytes bounds a URL read from stdin. Far longer than any health
	// endpoint, and short enough that a caller piping the wrong file in gets
	// an error instead of a probe of whatever it held.
	maxURLBytes = 8 << 10

	// maxHeaderBytes bounds the response headers the transport will read. The
	// headers are never used, so the bound only has to be generous enough
	// for a real server and small enough to make a hostile one harmless.
	maxHeaderBytes = 64 << 10
)

// HTTPOptions configures one HTTP check.
type HTTPOptions struct {
	// Method is GET or HEAD.
	Method string

	// Timeout is the total time allowed, every redirect included.
	Timeout time.Duration

	// FollowRedirects follows up to MaxRedirects redirects to the same host,
	// never from https to http. Without it a 3xx is the result.
	FollowRedirects bool

	// UserAgent is sent as the User-Agent header.
	UserAgent string

	// RootCAs replaces the system trust store when set. Only tests set it:
	// the command has no way to, so verification always uses the system
	// store and the standard SSL_CERT_FILE and SSL_CERT_DIR variables.
	RootCAs *x509.CertPool
}

// HTTPResult is the outcome of an HTTP check.
type HTTPResult struct {
	Result

	// Status is the final response's status code, or 0 when no response
	// arrived. It is set even when the result is a refusal, because the
	// caller reports the status whenever there was one.
	Status int
}

// ReadURL reads exactly one URL from r.
//
// This is how a caller keeps a URL - which may carry a token in its query -
// out of the process arguments, where any user on the machine can read it. A
// single trailing newline is allowed; anything else after the URL is an
// error, so that a caller who piped the wrong thing in finds out.
func ReadURL(r io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxURLBytes+1))
	if err != nil {
		return "", fmt.Errorf("cannot read the URL from stdin: %w", err)
	}

	if len(data) > maxURLBytes {
		return "", fmt.Errorf("stdin holds more than %d bytes; expected one URL", maxURLBytes)
	}

	line := strings.TrimSuffix(string(data), "\n")
	line = strings.TrimSuffix(line, "\r")

	switch {
	case line == "":
		return "", errors.New("stdin holds no URL")
	case strings.ContainsAny(line, "\r\n"):
		return "", errors.New("stdin holds more than one line; expected one URL")
	}

	return line, nil
}

// ParseURL validates a URL for an HTTP check.
//
// The errors never repeat the URL: it may carry a credential, and an error
// message ends up in a health-check log.
func ParseURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("a URL is required")
	}

	// url.Parse rejects control characters but accepts spaces, which no
	// valid request target contains.
	if strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return nil, errors.New("the URL contains whitespace or control characters")
	}

	target, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("the URL cannot be parsed")
	}

	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, errors.New("the URL scheme must be http or https")
	}

	// Refused rather than ignored: net/http would turn user info into an
	// Authorization header, and respondr sends no credentials.
	if target.User != nil {
		return nil, errors.New("the URL must not carry user info")
	}

	if target.Hostname() == "" {
		return nil, errors.New("the URL has no host")
	}

	if port := target.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, errors.New("the URL port must be between 1 and 65535")
		}
	}

	return target, nil
}

// ParseMethod validates --method.
func ParseMethod(method string) (string, error) {
	switch upper := strings.ToUpper(method); upper {
	case http.MethodGet, http.MethodHead:
		return upper, nil
	default:
		return "", errors.New("method must be GET or HEAD")
	}
}

// HTTP sends one request to target and reports its status.
//
// The body is closed unread, and the headers, which the transport parses
// within maxHeaderBytes, are never used or written anywhere. A health check
// has no use for either, and not reading the body means a large or hostile
// response costs nothing.
func HTTP(ctx context.Context, target *url.URL, opts HTTPOptions) HTTPResult {
	origin := redact(target)

	if opts.Timeout <= 0 {
		return HTTPResult{Result: usage("timeout must be more than 0")}
	}

	method, err := ParseMethod(opts.Method)
	if err != nil {
		return HTTPResult{Result: usage("%v", err)}
	}

	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	// Set by CheckRedirect when it stops at a redirect it will not follow.
	// The 3xx it stopped at is then the result, and this says why.
	var refused string

	client := &http.Client{
		Transport: newTransport(opts.RootCAs),
		// Total, redirects included, as well as the context: the client's
		// own timeout is what reports itself as a timeout in every phase.
		Timeout: opts.Timeout,
		// No Jar: cookies a server sets on a redirect are not sent on to
		// the next hop.
		Jar: nil,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if !opts.FollowRedirects {
				return http.ErrUseLastResponse
			}

			if reason := refuseRedirect(target, via[len(via)-1].URL, next.URL, len(via)); reason != "" {
				refused = reason

				return http.ErrUseLastResponse
			}

			return nil
		},
	}

	request, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
	if err != nil {
		return HTTPResult{Result: usage("%s: cannot build the request", origin)}
	}

	if opts.UserAgent != "" {
		request.Header.Set("User-Agent", opts.UserAgent)
	}

	response, err := client.Do(request)
	if err != nil {
		return HTTPResult{Result: failure("%s: %s", origin, describe(err, opts.Timeout))}
	}

	// Closed unread. With keep-alives disabled the connection is not reused,
	// so there is nothing to gain from draining it first.
	_ = response.Body.Close()

	result := HTTPResult{Status: response.StatusCode}

	switch {
	case refused != "":
		result.Result = Result{
			Code:    ExitRejected,
			Message: fmt.Sprintf("%s: stopped at a %d redirect: %s", origin, response.StatusCode, refused),
		}
	case response.StatusCode >= 200 && response.StatusCode <= 299:
		result.Result = Result{Code: ExitOK}
	default:
		result.Result = Result{
			Code:    ExitRejected,
			Message: fmt.Sprintf("%s: answered %d", origin, response.StatusCode),
		}
	}

	return result
}

// newTransport builds the transport for one check.
//
// Proxy is nil, so HTTP_PROXY, HTTPS_PROXY and NO_PROXY are ignored. A health
// check reaches the service it is checking directly; an inherited proxy
// variable would send the request, and any token in it, somewhere else.
func newTransport(roots *x509.CertPool) *http.Transport {
	return &http.Transport{
		Proxy:       nil,
		DialContext: (&net.Dialer{}).DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxHeaderBytes,
	}
}

// refuseRedirect says why a redirect from previous to next must not be
// followed, or returns the empty string when it may be.
//
// The host is compared with the original target's rather than the previous
// hop's, so a chain cannot walk somewhere else one step at a time. The port
// may change, which is what an http-to-https redirect on the same host does.
func refuseRedirect(origin, previous, next *url.URL, hops int) string {
	switch {
	case hops > MaxRedirects:
		return fmt.Sprintf("more than %d redirects", MaxRedirects)
	case next.Scheme != "http" && next.Scheme != "https":
		return "the redirect is not to an http or https URL"
	case previous.Scheme == "https" && next.Scheme == "http":
		return "the redirect is from https to http"
	case next.User != nil:
		return "the redirect carries user info"
	case !strings.EqualFold(next.Hostname(), origin.Hostname()):
		return "the redirect is to another host"
	default:
		return ""
	}
}

// redact returns the part of a URL a diagnostic may show: the scheme and the
// host. The path and query can carry a token, and user info is refused before
// a URL gets this far.
func redact(target *url.URL) string {
	return target.Scheme + "://" + target.Host
}

// scrubPattern matches what an error message from net/http or net/url may
// quote back: a quoted string - such as a Location header or a URL url.Parse
// refused - or a bare URL.
var scrubPattern = regexp.MustCompile(`"[^"]*"|[a-zA-Z][a-zA-Z0-9+.-]*://\S+`)

// scrub removes quoted strings and URLs from an error message.
func scrub(message string) string {
	return scrubPattern.ReplaceAllString(message, "[redacted]")
}

// describe turns a request error into a diagnostic that names the failure
// without repeating the URL. A *url.Error's own message contains the full
// URL, query included, so it is never printed as it is.
func describe(err error, timeout time.Duration) string {
	var (
		netErr  net.Error
		certErr *tls.CertificateVerificationError
		dnsErr  *net.DNSError
		opErr   *net.OpError
		urlErr  *url.Error
	)

	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Sprintf("no response within %s", timeout)
	case errors.As(err, &certErr):
		return "TLS certificate verification failed: " + scrub(certErr.Err.Error())
	case errors.As(err, &dnsErr):
		return "cannot resolve the host: " + scrub(dnsErr.Err)
	case errors.As(err, &opErr):
		return "connection failed: " + scrub(opErr.Err.Error())
	case errors.As(err, &urlErr):
		return "request failed: " + scrub(urlErr.Err.Error())
	default:
		return "request failed: " + scrub(err.Error())
	}
}
