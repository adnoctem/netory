# AGENTS.md - netory

netory is a Go networking toolkit in one Bazel/Bzlmod monorepo, MIT licensed, with no cgo: three
services - `protean`, `signpost`, `pivot` - and `respondr`, a static HTTP, TCP and DNS checker that
sits beside them with no server. Linux is the only supported server platform; the CLIs are built
for macOS too, for respondr and the subcommands that need no server.

- [ARCHITECTURE.md](ARCHITECTURE.md) describes how the services work, what they share and their known
  limitations. **Update it in the same change as the behaviour it describes.**
- [CONTRIBUTING.md](CONTRIBUTING.md) is the development workflow, the code conventions and the release
  procedure.
- [TODO.md](TODO.md) holds open work and unverified behaviour. Remove an item when it is done; add one when
  something is left unverified.
- [SECURITY.md](SECURITY.md) holds the trust boundaries; keep it accurate when they change.

Documentation describes the project as it is. Do not record how a decision was reached, what failed along the
way or who asked for what - in documents or in code comments. A comment explains the constraint the code depends
on, not its history.

## Repository tasks

| Task                        | Command                                            |
| --------------------------- | -------------------------------------------------- |
| Build everything            | `bazel build //...`                                |
| Test everything             | `bazel test //...`                                 |
| Test with the race detector | `bazel test //... --config=race`                   |
| Regenerate the BUILD files  | `bazel run //:gazelle`                             |
| Tidy the module graph       | `bazel mod tidy`                                   |
| Build the container images  | `bazel build --config=release //cmd/...:image`     |
| Load one image locally      | `bazel run --config=release //cmd/<service>:load`  |
| Build the release artifacts | `scripts/release-create.sh --version <version>`    |
| Verify a release builds     | `scripts/release-create.sh -v <version> --dry-run` |
| Run the hooks               | `pre-commit run --all-files`                       |
| Run the end-to-end tests    | `go test -tags e2e -timeout 10m ./tests/e2e/...`   |

Before committing or handing changed files back, run `pre-commit run --all-files`, resolve the
findings, and rerun after a hook modifies files. For implementation changes run
`bazel test //... --config=race`; for changes to the build or the packaging path finish with
`scripts/release-create.sh --version <version> --dry-run`.

Three things catch people out, in roughly this order:

- **Run gazelle after adding or moving a Go file, before `bazel test`.** A test file gazelle has not
  seen is not in any target, and `bazel test` then passes without running it.
- **`--config=race` cannot be the default.** rules_go's race instrumentation requires cgo, and the
  release configuration disables it. CI runs both configurations; so should you.
- **The Valkey-backed suites share one server.** `pkg/kv/valkeykv`, `internal/pivot/app` and
  `internal/pivot/server` each take their own logical database, and each cleans up only its own key
  prefixes. Never add a `SCAN *` plus `DEL`: it deletes another suite's keys mid-run, and the failure
  shows up in that other suite.

## Architecture and public APIs

- `cmd/<command>` is a thin entrypoint and nothing else. Application code lives in
  `internal/<command>`, and anything two services share lives in `pkg/`.
- respondr is a checker, not a service: no server, socket, secret, configuration or image. Its
  exit codes (0 success, 1 non-2xx or no address, 2 usage, 3 no answer) and its stdout - the
  status code, or the addresses - are a contract libsh's `lib::net::http_probe` depends on; do not
  change them. It never writes a response body, never uses a proxy, never sends credentials or
  cookies, never disables TLS verification and never prints a URL's path or query.
- `pkg/` is the shared foundation: one `kv.Store` interface with a Badger and a Valkey
  implementation, and `pkg/kv/kvtest` is the conformance suite **every implementation must pass**.
  A new store is finished when that suite passes under `--config=race`, not when it compiles.
- Each command's user-facing documentation is `cmd/<command>/README.md`, beside its entrypoint.
  ARCHITECTURE.md says how the command works; the README says how to use it. Link between them
  rather than duplicating either.
- The two JSON Schemas under `docs/schema/` are **generated** from the Go types that validate the
  documents they describe, through the shared `pkg/schema`. After changing a signpost manifest type
  or a pivot rule-document type, regenerate the committed file in the same change with
  `go test ./internal/<service>/<pkg> -run TestSchema -update`. A test fails if you forget, and a
  field added without declared bounds fails another one.
- Services hold credentials, so two layers must fail before anything is exposed. Keep it that way:
  do not collapse a check because another one already covers it.
- **No bundled defaults.** A configuration a service would install on an operator's behalf belongs
  in `docs/examples/` as a document they copy, read and edit - not in a Go constant. Tests compile
  every file in that directory.
- Badger takes a single writer, so protean and signpost are single-replica by construction. pivot is
  the multi-replica one, and everything it stores is in Valkey.
- Valkey has **no encryption at rest**. Anything sensitive pivot stores is sealed with `pkg/seal`
  before it is written, under a key derived from the service secret.

## Conventions

- Go, formatted by `gofmt` and linted by golangci-lint with the repository's `.golangci.yml`. The
  standard library is the default choice: `log/slog` through `pkg/log` rather than a third-party
  logger, and `testify` for assertions because the suites already read that way.
- **No cgo.** The release configuration sets `pure`, so a cgo dependency does not merely offend a
  preference - it cannot be released. Check before proposing one: a library whose Go client is a
  wrapper around a C FFI (Valkey GLIDE, for instance) is disqualified for that reason alone.
- **Ask before adding a dependency** that is not already in `go.mod` or `MODULE.bazel`, Go module or
  Bazel module alike. It must build with cgo disabled and carry an MIT-compatible licence.
- Return errors wrapped with `%w`; do not panic. Third-party libraries sit behind interfaces this
  repository owns. Where a policy decision exists, deny by default.
- Comments explain why, not what: the constraint, hazard or behaviour the code depends on. A comment
  that restates the line above it is noise. Where a test guards against a specific failure, say which.
  Do not cite document sections from code; describe the behaviour in place.
- Shell follows the shape libsh established and gopskit's scripts use: `set -euo pipefail`, the
  libsh preamble, `<domain>-<verb>[-<object>].sh` filenames with a matching `<domain>_<verb>::`
  function namespace, and a `#####` comment block over each function giving its Arguments, Outputs
  and Returns. shfmt's defaults decide the formatting.
- Pin every GitHub action to the exact commit of an exact release, with the full version in the
  comment - `# v7.0.1`, not `# v7`. A major-only comment names a moving tag, so the pin and the
  comment drift apart as soon as that tag moves. zizmor's `ref-version-mismatch` audit reports it,
  but only with a token: export `GH_TOKEN` before running the hooks, or CI catches it after you
  push.
- Prettier is authoritative for Markdown, JSON and YAML, and it renumbers lists, rewrites emphasis
  and reformats JSON. Write for it rather than fighting it, and run it before committing. Generated
  JSON under `docs/schema/` is excluded through `.prettierignore`.
- Conventional commits: `type(scope): summary`, imperative and lowercase, no trailing period.
  Types: `feat|fix|docs|refactor|test|chore|build|ci`. Scopes: a command name (`protean`,
  `signpost`, `pivot`, `respondr`), a shared package (`pkg/kv`, `pkg/event`), `build`, or `docs`. Explain the
  problem, the resulting behaviour and how it was checked. semantic-release derives the version from
  these, so a wrong type is a wrong release.
- netory is in 0.x: a breaking change takes the minor version, and the release script refuses
  anything that is not a plain `0.x.y`. Review that policy before graduating to 1.0.0.
- **Publishing is explicitly gated.** Do not push, tag or publish anything without the user's
  authorisation.

## Security review rules

- Never commit secrets, credentials or tokens. Fixtures are synthetic. The generated secrets in
  tests come from `secret.Generate()` and never leave the test process.
- Do not log a secret and do not put one in a process argument - that is why neither the Valkey
  password nor any other credential has a command-line flag. Encoding is not encryption.
- Each service takes exactly one secret and derives every key from it with HKDF under a
  purpose-specific label, so one compromised key reveals nothing about another. Never use the raw
  secret as a key.
- Never disable certificate verification, and never serve executable content over a connection that
  cannot be confirmed as encrypted - signpost answers 421 rather than guessing.
- An error message returned to a client says what failed, never which half of a check failed.
  Distinguishing "unknown client" from "wrong secret" turns one search space into two smaller ones.
- Verify downloaded content against an independently trusted digest before using it. Bazel's
  dependencies are digest-pinned, including the container base image, and that is deliberate.

## Layout

- `cmd/<command>/`: entrypoint plus that command's user-facing `README.md`.
- `internal/<command>/`: per-command application code; respondr's probes are in
  `internal/respondr/check`.
- `pkg/`: code shared across all three services, with `pkg/kv/kvtest` as the store conformance
  suite and `pkg/schema` as the JSON Schema generator both document formats use.
- `scripts/bazel/image.bzl`: the container image macro all three services use. respondr has no
  image; it is released as tarballs only.
- `tests/e2e/`: container-backed end-to-end tests, behind the `e2e` build tag.
- `scripts/`: `release-create.sh` builds the release artifacts and is a
  [libsh](https://github.com/adnoctem/libsh) consumer, so `LIBSH_DIR` has to point at an
  installation; `bazel-create-status.sh` produces the build stamps and deliberately needs nothing
  but Bash, Git and coreutils, because Bazel runs it on every build and reads its stdout as the
  stamp. `scripts/bazel/` holds the Starlark.
- `docs/`: this file, `ARCHITECTURE.md`, `CONTRIBUTING.md`, `TODO.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`, `docs/schema/` (generated JSON Schema) and
  `docs/examples/` (configuration an operator copies - **nothing here is compiled into a binary or
  installed by a service**; pivot ships no rule set at all).
- `dist/`: release output, ignored.
- This file lives at `docs/AGENTS.md`; the root `AGENTS.md` is a symlink. Edit this file.
