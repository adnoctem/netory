# netory Security Policy

## Reporting a Vulnerability

Report suspected vulnerabilities privately to [info+netory@adnoctem.co][report_contact]. Do not open a public issue
with exploit details, credentials or private system information before maintainers have had an opportunity to
assess the report.

Useful reports include:

- The affected service or command and its version (`<command> version`), whether it runs from a release binary
  or a container image, and the image tag or digest.
- The deployment mode - native TLS or behind a reverse proxy, and the `trusted_proxies` setting - and the relevant
  configuration.
- A minimal reproduction using synthetic data, the expected behaviour and the observed behaviour.
- The likely impact, the access required, and whether it is reachable from the network listener or only from the
  admin socket.
- A contact address for follow-up and your disclosure or acknowledgement preferences.

Remove secrets, tokens, client credentials, backend credentials and unrelated personal information from examples
and logs. If a credential has already been exposed, revoke or rotate it at the service that issued it; deleting a
file or log does not invalidate it.

Maintainers will assess the report, discuss reproduction or mitigation as needed, and coordinate a fix and public
disclosure when appropriate. Please coordinate publication while the issue is being addressed. This project is
maintained on a best-effort basis and does not promise a fixed response or remediation deadline.

If a problem originates in a dependency, a DNS provider's API, a backend behind pivot or the container base
image, report it to that project as well, and let netory's maintainers know when a default or a documented
deployment is affected.

## Versions and Fixes

netory is in pre-1.0 development. Fixes target the current development line and are published in a new release;
earlier releases do not receive backports. Minor releases may contain breaking changes - read the release notes
before upgrading.

Pin a release version, or an image digest, for reproducible deployments, and update deliberately to receive fixes.
`latest` tags and `releases/latest` download URLs always move to the newest release.

## Verifying Releases

Releases are signed keylessly through [Sigstore][sigstore]. No long-lived signing key exists. The release workflow
asks GitHub for an OpenID Connect token, which names the repository, the workflow file and the branch the run was
dispatched on, and exchanges it for a certificate from Sigstore's certificate authority that is valid for ten
minutes. The signature and the certificate are recorded in Sigstore's public transparency log, Rekor. A verifier
therefore trusts a workflow identity rather than a key, and should pin the exact identity and issuer rather than a
pattern:

| Release made from | Certificate identity                                                                |
| ----------------- | ----------------------------------------------------------------------------------- |
| `main`            | `https://github.com/adnoctem/netory/.github/workflows/release.yaml@refs/heads/main` |
| `next`            | `https://github.com/adnoctem/netory/.github/workflows/release.yaml@refs/heads/next` |

The issuer is always `https://token.actions.githubusercontent.com`. The workflow is dispatched on a branch, by
the Testing workflow or by hand, and refuses any branch but these two. A release from either is a normal release
rather than a prerelease, so check which branch a release came from before deciding which identity to accept.

What a release signs, and how to check it:

- **`CHECKSUMS_SHA256.txt`** covers every tarball and is signed with `cosign sign-blob`. The signature,
  certificate and log entry are published beside it as `CHECKSUMS_SHA256.txt.sigstore.json`. Verify the file
  with `cosign verify-blob`, giving it the bundle, the identity and the issuer, then each tarball against the
  file with `sha256sum -c`. The file is signed before the release is published, so a release without its bundle
  is a partial one.
- **Each tarball** has a SLSA build provenance attestation from `actions/attest-build-provenance`, stored with
  GitHub. `gh attestation verify` with `--repo adnoctem/netory` and `--cert-identity` checks it and shows the
  commit and the workflow run that built the tarball.
- **Each service image** is signed by digest with `cosign sign --recursive`, which covers the multi-architecture
  index and each architecture's image. Verify it by digest with `cosign verify`, giving it the identity and the
  issuer.

The root README shows the complete commands. A valid signature proves that the release workflow on that branch
produced the artifact, and that nobody changed it afterwards - on GitHub, in GHCR or in transit. It does not prove
that the commit it was built from is free of defects, and anyone able to push to `main` or `next` and dispatch the
workflow can produce a validly signed release.

Container images are built from the release tag in CI without a shared build cache, on a distroless base pinned by
digest, and contain the service binary, a CA bundle and nothing else.

## Trust and Privilege Boundaries

- **Admin socket.** Every administrative action, including reading and replacing credentials, goes through each
  service's Unix socket. Access is controlled by file permissions: the service user and root can administer the
  service. Anyone who can execute commands inside a container as either user has full administrative access.
- **Network listeners.** protean authenticates every update with a per-host token. signpost serves anonymous
  reads only and has no network publishing API. pivot authenticates every customer request and forwards only
  `GET`, `HEAD` and `POST`.
- **Reverse proxies.** In proxy mode, `trusted_proxies` decides whose `X-Forwarded-*` headers are believed. An
  over-broad list lets a client choose its apparent address - defeating per-source rate limits and anonymised
  logging - and, for signpost, whether a request counts as encrypted.
- **signpost** distributes code its clients execute without review. Require signed bundles
  (`publish.require_signature`) where publishers can sign, keep the truncation check enabled, and restrict who can
  reach the admin socket. Anyone who can publish can serve arbitrary code to every client of the instance.
- **pivot** is one of two layers. Path rules cannot see data reachable through associations of an allowed entity;
  each customer's backend credential must carry only the permissions that customer needs, and the backend must
  not be reachable by customers directly. Valkey must be on an internal network, with authentication and TLS where
  available; pivot seals sensitive values itself because Valkey stores data in plaintext.
- **respondr** runs inside the images it checks, frequently with a token in the URL. It writes no response body
  or headers, refuses URLs with user info, sends no cookies, ignores proxy environment variables, always verifies
  TLS certificates against the system trust store, follows redirects only when asked and then only to the same
  host and never from `https` to `http`, and names only a URL's scheme and host in its diagnostics. A URL given
  as `-` is read from stdin, which keeps it out of the process arguments other users can read. Anyone who can
  set `SSL_CERT_FILE` or `SSL_CERT_DIR` for the process chooses which certificates it trusts.
- **Example configuration** under `docs/examples/` is a starting point, not a reviewed policy for any particular
  installation. Read a rule set before applying it.

## Secrets and Diagnostics

- Each service's single secret derives every key it uses. Deliver it as a file, a systemd credential or a
  container secret in preference to an environment variable, and back it up separately from data and backups: an
  encrypted database or a sealed backup cannot be opened without it.
- No secret is accepted as a command-line flag, and `list` and `config view` output redact credentials.
- Logs anonymise client addresses by default. Logs at `debug` level, `full` client addresses and access logs may
  still contain personal data; inspect and redact them before sharing.
- Secret scanning runs on every commit but does not guarantee that every sensitive value is detected.

## Development Environment

Tests generate their secrets with `secret.Generate()` and use synthetic fixtures. The Valkey-backed tests and the
end-to-end suite start containers through the local Docker engine and bind local ports; run them on a trusted
machine. `scripts/release-create.sh` sources code from `LIBSH_DIR`; use a trusted libsh installation of a pinned
release.

<!-- General links -->

[sigstore]: https://www.sigstore.dev/

<!-- Contact links -->

[report_contact]: mailto:info+netory@adnoctem.co
