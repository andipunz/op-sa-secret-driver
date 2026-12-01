# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-01

### Fixed

- One missing item could use up the service account's rate limit and make every secret
  on the cluster fail ([#15](https://github.com/andipunz/op-sa-secret-driver/issues/15)):
  - Permanent errors (item, vault or field not found, no access, invalid reference) are
    no longer retried with a freshly authenticated client.
  - Rate-limit errors are now recognized as the SDK actually returns them (a wrapped
    `rate limit exceeded` message rather than `*RateLimitExceededError`), so they are no
    longer retried either.
  - SDK clients are re-created at most every 15 seconds, and failed logins aren't
    repeated within that time, which stops the `invalid client id` errors that rapid
    re-creation caused.

### Added

- Rate-limit circuit breaker: after a rate-limit error, no requests are sent to
  1Password (including `/SecretProvider.Versions` polling) for 1 minute, doubling up to
  15 minutes. Logged once when it opens and once when requests succeed again.
- Failure cache: a permanent failure is remembered per reference for 10 seconds,
  doubling up to 5 minutes, so a crash-looping task no longer hits 1Password on every
  restart. A `/SecretProvider.Versions` poll that finds the item clears it.
- `OP_STALE_IF_ERROR` (default `true`): while 1Password is rate-limited or unreachable,
  serve the last value resolved for a reference instead of failing (never for
  `reuse=false`, and never for permanent errors).
- `GET /metrics` on the plugin socket: Prometheus counters of 1Password requests and
  errors by class, the breaker state, stale values served and failing references.
- README: how restart policies without `max_attempts` turn a missing item into a
  quota-burning loop, and the plan quotas.

### Changed

- The `secret resolved` log line reports `source` (`cache`, `1password` or `stale`)
  instead of `cached`.
- With `OP_STALE_IF_ERROR=true`, the last value of each reference stays in memory even
  with `OP_CACHE_TTL=0` (it is only served when 1Password can't be asked).

## [0.2.0] - 2026-11-11

### Added

- `POST /SecretProvider.Versions` on the plugin socket: reports the version (item ID and
  last change) of each secret's 1Password item without resolving values, so tools like
  swarm-gitops can restart services when a secret changes. Costs one vault list plus one
  item list per vault per call. A changed version drops that reference's cached value.

## [0.1.0] - 2026-09-25

### Added

- Docker Swarm `secretprovider` plugin resolving `op://` references via the official
  1Password Go SDK, authenticated with a Service Account token — no 1Password Connect
  server required.
- `OP_SERVICE_ACCOUNT_TOKEN_FILE` plus a bind mount as the recommended way to supply
  the token, so it never appears in `docker plugin inspect`; the file is re-read on
  every reconnect, so token rotation doesn't require restarting the plugin.
- In-memory caching (`OP_CACHE_TTL`) with coalescing of concurrent identical lookups,
  so a service scaled to many replicas (or a large stack redeploy) costs at most one
  1Password API call per reference instead of one per task.
- Cross-compiling, digest-pinned Dockerfile producing a static binary on a `scratch`
  rootfs for both `linux/amd64` and `linux/arm64` from a single host, no QEMU needed.
- CI (GitHub Actions): `gofmt`/`go vet`/`go test -race`/`govulncheck` on every push and
  PR, plus a GitHub Container Registry (ghcr.io) publish of both architectures and a
  GitHub Release on tagged releases.
- MIT license; third-party license notices for the SDK's transitive dependencies.

[Unreleased]: https://github.com/andipunz/op-sa-secret-driver/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/andipunz/op-sa-secret-driver/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/andipunz/op-sa-secret-driver/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/andipunz/op-sa-secret-driver/releases/tag/v0.1.0
