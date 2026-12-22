# respondr

Static HTTP, TCP and DNS checker. It makes one HTTP request, one TCP connect or one name lookup, and
reports the result as an exit code. It is not a service: it has no server, no configuration and no
state, and it sits beside netory's services as the check a container or a script runs against them -
or against anything else.

respondr is built for health checks on images with no shell. It is one static executable with no
runtime dependencies, so an image adds it from the release tarball and runs it in exec form:

```dockerfile
HEALTHCHECK CMD ["/usr/bin/respondr", "http", "http://127.0.0.1:3000/health"]
```

It reports a status and an exit code and nothing else. It never writes a response body or headers,
follows no redirect to another host, verifies every certificate, ignores proxy variables and sends no
credentials or cookies. libsh's `lib::net::http_probe` calls it with the same arguments and expects the
same exit codes.

How respondr fits into netory, and what it refuses to do and why, is described in the
[Architecture](../../docs/ARCHITECTURE.md#respondr). This file is how to use it.

## Installation

Releases publish respondr for `linux` and `darwin`, each for `amd64` and `arm64`:

```sh
curl -fsSL https://github.com/adnoctem/netory/releases/latest/download/respondr_linux_amd64.tar.gz \
  | tar -xzf - respondr
sudo install -m 0755 respondr /usr/local/bin/respondr
```

The tarball holds `respondr`, `LICENSE` and `README.md`. Replace `latest` with a tag such as `v0.2.0` to
pin a release, which is what an image build should do: pin the tarball's URL and SHA-256, and verify
the release when the pin changes, as the [Security Policy](../../docs/SECURITY.md#verifying-releases)
describes. There is no container image; respondr is
meant to be copied into one. Building from source is `bazel build --config=release //cmd/respondr`;
see [`docs/CONTRIBUTING.md`](../../docs/CONTRIBUTING.md).

## Usage

```text
respondr http [--timeout SECONDS] [--follow-redirects] [--method GET|HEAD] URL
respondr tcp  [--timeout SECONDS] HOST:PORT
respondr dns  [--timeout SECONDS] NAME
respondr version [--json]
```

`--timeout` takes a number of seconds, fractions allowed, more than 0 and at most 3600.

### Exit status

| Code | `http`                                 | `tcp`                       | `dns`                       |
| ---- | -------------------------------------- | --------------------------- | --------------------------- |
| 0    | a 2xx status                           | connected                   | at least one address        |
| 1    | any other status                       | -                           | no addresses                |
| 2    | invalid usage or URL                   | invalid usage               | invalid usage               |
| 3    | no response: transport, TLS or timeout | connect failed or timed out | resolver failure or timeout |

Code 2 is never a property of the target, so a health check that exits 2 is written wrong. Every
error the command line itself produces - an unknown command or flag, a missing argument, a bad
`--timeout` - is code 2.

Diagnostics go to stderr. They name the scheme and host of a URL but never its path, query or user
info, and never include anything the server sent.

### http

```sh
respondr http http://127.0.0.1:3000/health                  # 200, exit 0
respondr http --method HEAD https://example.com/             # HEAD instead of GET
respondr http --follow-redirects http://example.com/         # follows the upgrade to https
printf '%s\n' "$url" | respondr http -                      # URL from stdin
```

- Sends one request, `GET` by default. `--timeout` is the total time, every redirect included; the
  default is 10 seconds.
- Prints the final status code, three digits and a newline, whenever a response arrived - including a
  status that exits 1. Nothing is printed on stdout when no response arrived.
- Accepts only `http` and `https` URLs with a host, and refuses a URL with user info. A URL of `-`
  reads exactly one URL from stdin: one line, an optional trailing newline, nothing after it, and
  stdin closed after it. That keeps a URL carrying a token out of the process arguments, which any
  user on the machine can read.
- Closes the response body unread. The response headers are parsed only as far as the status line
  needs, and are bounded at 64 KiB.
- Verifies TLS certificates against the system trust store, always. `SSL_CERT_FILE` and
  `SSL_CERT_DIR` select a different store on Linux, as for any Go program; there is no flag that
  disables verification.
- Ignores `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and every other proxy variable, and sends no
  `Authorization` header and no cookies. The `User-Agent` is `respondr/<version>`.
- Without `--follow-redirects`, a 3xx status is the result and exits 1. With it, respondr follows at
  most 5 redirects, each to the same host name as the URL it was given - the port may change - and
  never from `https` to `http`. A redirect it will not follow ends the check with that 3xx status and
  exit 1, and stderr says which rule stopped it.

### tcp

```sh
respondr tcp 127.0.0.1:5432
respondr tcp --timeout 2 '[::1]:6379'
```

Opens one TCP connection and closes it without writing anything. The port must be numeric. The
default timeout is 5 seconds and includes the name lookup. Nothing is printed on stdout.

### dns

```sh
respondr dns valkey.internal
```

Resolves `NAME` with Go's own resolver, which reads `/etc/hosts`, `/etc/resolv.conf` and
`/etc/nsswitch.conf` itself and needs no libc, and prints each unique address on its own line in the
order the resolver returned them. An IP literal resolves to itself. The default timeout is 5 seconds.

## Health checks

Docker and Compose run an exec-form check without a shell:

```yaml
healthcheck:
  test:
    [
      "CMD",
      "/usr/bin/respondr",
      "http",
      "--timeout",
      "3",
      "http://127.0.0.1:3000/health",
    ]
  interval: 30s
  timeout: 5s
```

Kubernetes has its own `httpGet` and `tcpSocket` probes, and needs respondr only for a check those
cannot express - an `httpGet` probe over HTTPS does not verify the certificate, for instance:

```yaml
livenessProbe:
  exec:
    command:
      [
        "/usr/bin/respondr",
        "http",
        "--timeout",
        "3",
        "https://app.example.com:8443/health",
      ]
```

Keep respondr's `--timeout` below the orchestrator's own, so that a slow target is reported as
exit 3 with a diagnostic rather than as a check the orchestrator killed.
