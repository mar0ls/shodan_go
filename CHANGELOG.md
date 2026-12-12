# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2026-12-12

### Added
- `internetdb` command and `Client.GetInternetDB` for fast, free host enrichment via Shodan InternetDB (no API key or credits required).
- `scan` command (`submit`, `status`, `list`) and `RequestScan`, `GetScanStatus`, `ListScans` API methods for on-demand scanning.
- `alert` command (`list`, `info`, `create`, `delete`) and `ListAlerts`, `GetAlert`, `CreateAlert`, `DeleteAlert` API methods for network monitoring alerts.
- `info` and `version` (`-v`, `--version`) commands with `-ldflags` build metadata injection.
- `--concurrency N` worker pool for batch `host` and `internetdb` lookups (preserving input order).
- `--format csv` and `--fields` custom column selection on `search`, `host`, and `internetdb`.
- Consistent `--format` and `--out` support across `host`, `count`, `dns`, `resolve`, `reverse`, `info`, and `myip`.
- `--facets` flag on `count` and `search`, plus `Tags`, `Vulns` (with per-CVE details in `search` JSON output), `--history`, `--minify`, and `--continue-on-error` on `host`.
- Full DNS pagination (`GetDomainPage`, `GetDomainAll`) for `dns --all-records` and `--max-pages`.
- Automatic 100-item batching in `ResolveHostnames` and `ReverseIPs`.
- Typed `*shodan.APIError` with Shodan error message extraction and `Retry-After` parsing, plus `WithHTTPClient`, `WithTimeout`, `WithUserAgent`, and `WithInternetDBURL` client options.
- `LICENSE` (MIT), `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `Makefile` dev targets, `windows/arm64` release build, and `checksums.txt`.

### Changed
- Changed Go module path in `go.mod` from `shodan` to `github.com/mar0ls/shodan_go` to support `go install github.com/mar0ls/shodan_go@latest` and library imports.
- Split CLI into modular per-command files (`main.go`, `format.go`, `cmd_*.go`).
- Removed unconditional credit header printing on `stdout` before `host`/`search` so pipes (`jq`, `awk`, CSV/JSON/NDJSON) receive clean output.

### Security
- Control characters (terminal escapes, bidi overrides, line breaks) in banner and DNS data are removed from `text`, `tsv`, and `csv` output.
- `csv` cells that a spreadsheet would run as a formula are prefixed with `'`.

### Fixed
- `internetdb` batch lookups no longer stop at the first address without data.
- `host`, `internetdb`, and the first `search` page retry `429` and `5xx` responses.
- `--version` reports the module version for `go install` builds.
- Fixed `host` never showing country or city (host lookups return them at the top level).
- Fixed batch `host` and `internetdb` lookups with `--concurrency` reporting `context canceled` instead of the error that stopped them.
- Fixed `search --page N --all` ignoring `--page N` and restarting from page 1.
- Fixed malformed `facets` query formatting in `CountHosts` and numeric facet decoding (`port`).
- Made retries skip non-retryable 4xx errors and made inter-page pauses/retries honor `context.Context` and `Ctrl+C` (preserving partial results).

## [1.1.0] - 2026-06-23

### Changed
- Slimmed the README and moved scripting recipes to `docs/RECIPES.md`.

### Removed
- Removed unused compatibility aliases.

## [1.0.2] - 2026-06-22

### Fixed
- Validated exact argument count for `host` and `dns` commands and added regression tests.
- Added DNS output cap (`--all-records`), country code fallback, and expanded test coverage.

## [1.0.1] - 2026-06-13

### Fixed
- Excluded `gosec` G703/G704 taint false positives in CI linting.

## [1.0.0] - 2026-04-05

### Added
- Initial release with `host`, `search`, `count`, `dns`, `resolve`, `reverse`, and `myip` commands and cross-platform release archives.
