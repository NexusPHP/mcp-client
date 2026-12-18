# Changelog

All notable changes to `nexusphp/mcp-client` are documented in this file. The package is a read-only mirror of
[NexusPHP/mcp](https://github.com/NexusPHP/mcp), tagged in lockstep with it, so a version with no entry here has no
change to this package. The changelog of the whole SDK is at
[CHANGELOG.md](https://github.com/NexusPHP/mcp/blob/1.x/CHANGELOG.md).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased](https://github.com/NexusPHP/mcp/commits/1.x)

### Fixed

- An authorization request asking for `offline_access` carries a single `prompt` that merges `consent` with the values
  of the authorization endpoint's own `prompt`, and drops `none`. Previously, it carried a second `prompt`.

## [v1.5.2](https://github.com/NexusPHP/mcp/compare/v1.5.1...v1.5.2) - 2026-12-08

No changes.

## [v1.5.1](https://github.com/NexusPHP/mcp/compare/v1.5.0...v1.5.1) - 2026-11-16

No changes.

## [v1.5.0](https://github.com/NexusPHP/mcp/compare/v1.4.0...v1.5.0) - 2026-11-16

### Added

- `AuthorizationOptions::$skipOfflineAccessConsent` leaves `prompt=consent` out of an authorization request asking
  for `offline_access`, for authorization servers that refuse a forced consent screen.
- The client, transport and authorization timeouts and the supervised transport's restart delay and window declare
  their float ranges for static analysis.

### Changed

- `StreamableHttpClientTransport`'s default client follows no redirect, and any client's answer from another
  origin fails the exchange with `RedirectRefusedException`. Previously, the default client followed redirects and
  resent the request body to wherever they led.

### Fixed

- The client refuses an authorization URL with a backslash, whitespace or control character, so
  `http://evil.example\@localhost` no longer passes as loopback. It also refuses a percent-encoded or non-ASCII
  host, `0.0.0.0`, `::`, an IPv4-mapped IPv6 address and a non-canonical IPv4 form such as `127.1`.
- The client-credentials grant works against an authorization server that does not advertise PKCE. Previously,
  discovery refused it, and only the authorization-code grant needs PKCE.
- A redirect URI on a loopback host must use `http`. Previously, any scheme was accepted.
- `StdioClientTransport::close()` waits for the server subprocess to exit after closing its stdin, and kills
  it only after `$shutdownTimeout` seconds (default 2). Previously, it killed the subprocess at once.
- The client reads a Bearer challenge from any `WWW-Authenticate` header line. Previously, it read only the
  first, and missed a Bearer challenge sent after another scheme's.

## [v1.4.0](https://github.com/NexusPHP/mcp/compare/v1.3.0...v1.4.0) - 2026-10-27

### Added

- `AuthorizationOptions::$sendScopeOnRefresh` names the token's scopes on a refresh-token request,
  for authorization servers that refuse a refresh without them.

## [v1.3.0](https://github.com/NexusPHP/mcp/compare/v1.2.1...v1.3.0) - 2026-10-23

No changes.

## [v1.2.1](https://github.com/NexusPHP/mcp/compare/v1.2.0...v1.2.1) - 2026-10-18

No changes.

## [v1.2.0](https://github.com/NexusPHP/mcp/compare/v1.1.0...v1.2.0) - 2026-10-13

No changes.

## [v1.1.0](https://github.com/NexusPHP/mcp/compare/v1.0.0...v1.1.0) - 2026-10-05

### Fixed

- The client sends the `resource` parameter exactly as the protected resource metadata publishes it, so an
  authorization server that matches the identifier byte-for-byte accepts a pathless resource such as
  `https://mcp.example.com`.
- A name under `.localhost` counts as loopback for the redirect URI and for `allowInsecureLoopback`, so a
  local setup that separates tenants by host works.
- `StdioClientTransport`'s default environment also passes `COMSPEC`, `PATHEXT`, `PROGRAMDATA`, `PROGRAMFILES`,
  `PROGRAMFILES(X86)`, `PROGRAMW6432` and `WINDIR`, which programs a server launches on Windows depend on.
- A script that ends without closing a started `StdioClientTransport` exits cleanly, where it used to die at
  shutdown with a fatal `FiberError`.

## [v1.0.0](https://github.com/NexusPHP/mcp/compare/v0.16.0...v1.0.0) - 2026-09-04

### Added

- The first tagged version of this package, a read-only subtree mirror of `NexusPHP/mcp` tagged in lockstep with
  `nexusphp/mcp`.
- Time is injectable via [`nexusphp/clock`](https://github.com/NexusPHP/clock), a new dependency:
  `AuthorizedHttpClient` takes a `Clock`, and `SupervisedTransport` takes a `Stopwatch`, monotonic by default.
- `CancellableDelayInterface` and its `EventLoopDelay` implementation: a `Nexus\Clock\Delay` whose sleep an
  Amp cancellation can abort.

### Changed

- `SupervisedTransport`'s `clock` closure is now a `stopwatch` (`Nexus\Clock\Stopwatch`). See
  [BREAKING_CHANGES.md](https://github.com/NexusPHP/mcp/blob/1.x/BREAKING_CHANGES.md).
- The `nexusphp/assert` floor is `^1.5`.
