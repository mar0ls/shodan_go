# Shodan-Go CLI

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go)](https://go.dev/doc/install)
[![Build](https://github.com/mar0ls/shodan_go/actions/workflows/build.yml/badge.svg)](https://github.com/mar0ls/shodan_go/actions/workflows/build.yml)
[![Test](https://github.com/mar0ls/shodan_go/actions/workflows/test.yml/badge.svg)](https://github.com/mar0ls/shodan_go/actions/workflows/test.yml)
[![Lint](https://img.shields.io/badge/lint-golangci--lint-blue)](.golangci.yml)
[![Release](https://img.shields.io/github/v/release/mar0ls/shodan_go)](https://github.com/mar0ls/shodan_go/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A fast, zero-dependency command-line interface and Go client for the Shodan API.

![shodan_go demo: --help, internetdb lookup, and tabular output](docs/assets/demo.gif)

## Overview

`shodan_go` exposes common Shodan endpoints through a single binary (and an importable Go client at `github.com/mar0ls/shodan_go/api`):
InternetDB and host lookup, paginated search, facet aggregations, count, DNS records, hostname resolution, reverse DNS, on-demand scans, network alerts, account info, and your public IP.

## Features

- Twelve commands: `internetdb`, `host`, `search`, `count`, `dns`, `resolve`, `reverse`, `scan`, `alert`, `info`, `myip`, `version`
- **Free zero-key enrichment** via `internetdb` (ports, CPEs, hostnames, tags, CVEs — no `SHODAN_API_KEY` or credits needed)
- Clean `stdout` for pipes (`jq`, `awk`, Excel/Sheets, CI) with `--format` (`text`, `json`, `ndjson`, `tsv`, `csv`), custom `--fields`, and `--out <file>`
- Resumable search pagination (`--page N --all`) with `--max-pages`, `--fail-on-partial`, `--fail-on-empty`, smart retries (`429`/`5xx` + `Retry-After`), and graceful `Ctrl+C` partial saves
- Facet aggregations (`--facets country:10,port:5`) on both `count` (zero credits) and `search`
- Rich `host` output (`Tags`, `Vulns`/CVEs, `--history`, `--minify`) and concurrent resilient batch lookups (`--input`, `--concurrency N`, `--continue-on-error`)
- On-demand scanning (`scan submit|status|list`) and network monitoring alerts (`alert list|info|create|delete`)
- Full DNS pagination (`dns --all-records`) and automatic 100-item batching for `resolve` and `reverse`
- API key read from the environment only, never hardcoded or leaked in error messages

## Requirements

- Go 1.25 or newer (to install or build from source)
- A Shodan API key (not needed for `internetdb`)
- Network access to `https://api.shodan.io` (and `https://internetdb.shodan.io` for `internetdb`)

## Installation

### `go install`

```bash
go install github.com/mar0ls/shodan_go@latest
```

This installs the binary as `shodan_go`; the examples below use the release name `shodan-go`.

### Pre-built binary

Grab the latest release and verify with `checksums.txt` from [GitHub Releases](https://github.com/mar0ls/shodan_go/releases/latest):

```bash
# Linux (amd64)
tar -xzf shodan-go-linux-amd64.tar.gz
./shodan-go --version

# macOS (Apple Silicon)
tar -xzf shodan-go-macos-arm64.tar.gz
./shodan-go --version

# Windows (amd64 / arm64): extract shodan-go-windows-amd64.zip
```

### From source

```bash
git clone https://github.com/mar0ls/shodan_go.git
cd shodan_go
make build
```

## Configuration

Set your API key via environment variable. The CLI exits with an error if it is
not set (except for `internetdb`, `--help`, and `--version`).

```bash
export SHODAN_API_KEY="your_api_key"
```

## Usage

```bash
./shodan-go <command> [options]
```

### Commands

| Command | Description |
|---|---|
| `internetdb [options] <ip> [...]` | Fast free lookup via Shodan InternetDB (**no API key required**) |
| `info [--format text\|json] [--out <file>]` | Show API plan, remaining query/scan credits, and capabilities |
| `host [options] <ip>` | Detailed information (ports, tags, CVEs) for one host IP |
| `host [options] --input <file\|->` | Concurrent batch host lookup (`--concurrency`, `--continue-on-error`) |
| `search [options] <query>` | Search hosts by Shodan query (100 results/page) |
| `count [options] <query>` | Count results and facets **without consuming query credits** |
| `dns [options] <domain>` | DNS records and subdomains (`--all-records` paginates all pages) |
| `resolve [options] <hostname> [...]` | Resolve hostnames to IPs (auto-batched in chunks of 100) |
| `reverse [options] <ip> [...]` | Reverse DNS for IPs (auto-batched in chunks of 100) |
| `scan <submit\|status\|list> [...]` | Submit on-demand scans (scan credits), check status, or list scans |
| `alert <list\|info\|create\|delete> [...]` | Manage Shodan network monitoring alerts for IP/CIDR ranges |
| `myip [--format text\|json] [--out <file>]` | Show your public IP as seen by Shodan |
| `version` / `--version` | Show CLI version, commit, and build timestamp |

### Common options

| Option | Supported commands | Description |
|---|---|---|
| `--format F` | all API commands except `alert delete` | Output format: `text`, `json`, plus `ndjson`/`tsv`/`csv` (`search`, `host`, `internetdb`) and `tsv` (`resolve`, `reverse`) |
| `--fields LIST` | `search`, `host`, `internetdb` | Custom comma-separated columns for `tsv`/`csv` output |
| `--out <file>` | all API commands except `alert delete` | Write JSON output to a file (relative or absolute path) |
| `--input <file\|->` | `host`, `internetdb`, `resolve`, `reverse`, `scan submit`, `alert create` | Read newline-separated targets from file or stdin (`#` comments ignored) |
| `--no-header` | `search`, `host`, `internetdb`, `resolve`, `reverse` | Suppress header/metadata lines in `text`/`tsv`/`csv` output |

### Command-specific options

- **`internetdb`**: addresses without data are skipped in batch mode; `--concurrency N` (default `4`), `--continue-on-error`, `--fields` (`ip,ports,hostnames,tags,vulns,cpes`)
- **`host`**: `--concurrency N` (default `1`), `--history`, `--minify`, `--continue-on-error`, `--fields` (`ip_str,port,ports,transport,org,isp,asn,os,product,version,http_title,country,country_code,city,hostnames,domains,tags,vulns,timestamp`; the per-service fields `port`, `transport`, `product`, `version`, `http_title`, `timestamp` are filled by `search` only)
- **`search`**: `--page N` (start page; resumes when combined with `--all`), `--all`, `--max-pages N`, `--facets LIST`, `--fields`, `--fail-on-empty`, `--fail-on-partial`
- **`count`**: `--facets LIST` (e.g. `country:10,port:5`)
- **`vulns`**: text, `tsv` and `csv` list CVE IDs; `search --format json|ndjson` also keeps Shodan's per-CVE details (`cvss`, `verified`, ...)
- **`dns`**: `--all-records` (paginate all API pages and remove the 50-record cap), `--max-pages N` (requires `--all-records`)
- **`scan`**: `submit [--input <file\|->] <ip\|cidr> [...]`, `status <id>`, `list`
- **`alert`**: `list`, `info <id>`, `create --name <name> [--expires <sec>] [--input <file\|->] <ip\|cidr> [...]`, `delete <id>`

`-h` / `--help` prints usage for the CLI.

### Examples

```bash
# Free instant lookup (no SHODAN_API_KEY required!)
./shodan-go internetdb 1.1.1.1 8.8.8.8
./shodan-go internetdb --input ips.txt --concurrency 8 --continue-on-error --format csv --fields ip,ports,vulns

# Check plan and credits
./shodan-go info
./shodan-go info --format json

# Host lookup (single IP, JSON, or concurrent resilient batch)
./shodan-go host 8.8.8.8
./shodan-go host --format json --history 8.8.8.8
./shodan-go host --input ips.txt --concurrency 4 --continue-on-error --format csv --fields ip_str,org,ports,vulns

# Search: single page, facets, custom CSV report, or resume from page 38
./shodan-go search "apache country:PL"
./shodan-go search --facets country:10,port:5 "nginx"
./shodan-go search --format csv --fields ip_str,port,org,vulns "apache country:PL" > report.csv
./shodan-go search --page 38 --all --max-pages 5 --out results.json "webcam country:PL"

# On-demand scanning & network monitoring alerts
./shodan-go scan submit 8.8.8.8 1.1.1.1
./shodan-go scan list
./shodan-go alert create --name "Production" 198.20.69.0/24
./shodan-go alert list

# Pipe clean NDJSON straight into jq
./shodan-go search --format ndjson "nginx country:DE" | jq -r '.ip_str'

# Count and facet breakdowns without consuming credits
./shodan-go count --facets country:10,port:5 "apache"
./shodan-go count --facets org:10 --format json "nginx country:PL"

# DNS records (first page capped at 50, or full paginated fetch)
./shodan-go dns example.com
./shodan-go dns --all-records --format json example.com

# Resolve and reverse DNS (positional or from stdin/file)
./shodan-go resolve google.com cloudflare.com
cat hosts.txt | ./shodan-go resolve --input - --format tsv --no-header
./shodan-go reverse 8.8.8.8 1.1.1.1

# Public IP and version
./shodan-go myip --format json
./shodan-go --version
```

More automation snippets (count reports, NDJSON streaming, CI smoke tests,
PowerShell, Makefile) live in [docs/RECIPES.md](docs/RECIPES.md).

## Error handling and retries

`search`, `host`, and `internetdb` retry transient failures; `--all` adds safeguards between pages:

- **Rate-limit delay:** 1-second context-aware pause between page requests.
- **Smart retries with backoff:** transient errors (`429 Too Many Requests`, `5xx`, and network failures) get up to 3 attempts (waiting 2 s, then 4 s, or longer if `Retry-After` asks for it). Permanent errors (`400`, `401`, `403`, `404`) fail fast. `scan submit` and `alert create` are never retried, so they cannot spend credits or create alerts twice.
- **Addresses without data:** in batch mode `internetdb` reports them on `stderr` and carries on.
- **Partial results preserved:** if a later page fails or you press `Ctrl+C`, pages fetched so far are still printed and saved to `--out`.
- **Resume support:** on failure or interruption, re-run with `--page N --all` to resume from page `N`.

```bash
# Resume an interrupted search from page 38
./shodan-go search --page 38 --all --out results.json "webcam country:PL"
```

## Security

| Concern | Mitigation |
|---|---|
| API key in URLs | Passed via `url.Values`, never via `fmt.Sprintf` |
| API key in error messages | `sanitizeErr` strips the key from `*url.Error` before logging |
| URL/path injection via IP/domain | `url.PathEscape` applied before embedding in the URL path |
| Hostile banner/DNS data | Control characters are removed from `text`, `tsv` and `csv` output; `csv` cells starting with `=`, `+`, `-`, `@` get a leading `'`. `json`/`ndjson` keep the original values |
| Output file path traversal | `filepath.Clean` plus a `..` traversal check (absolute paths allowed) |
| Hanging requests | Every request uses `context.Context`, signal cancellation, and a configurable timeout (30 s default) |
| Secret in source code | `SHODAN_API_KEY` is read from the environment only |

## Using as a Go library

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

func main() {
	client := shodan.NewClient(
		os.Getenv("SHODAN_API_KEY"),
		shodan.WithTimeout(15*time.Second),
	)
	res, err := client.CountHosts(context.Background(), "nginx", "country:5", "port:5")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Total: %d\n", res.Total)
}
```

## Development

```bash
# Build, test with race detector + coverage, lint, and regenerate docs
make build
make test
make lint
make docs

# Cross-platform builds (injecting version/commit/date)
./scripts/build.sh linux-amd64
./scripts/build.sh macos-arm64
./scripts/build.sh windows-amd64
./scripts/build.ps1 -Target local
```

Test coverage is around 95% for the CLI and above 95% for the `api` package.

## Project structure

```text
.
├── .github/workflows/   # CI: build matrix, race tests, coverage, lint, docs check, checksummed releases
├── api/                 # Importable Shodan API client (github.com/mar0ls/shodan_go/api)
│   ├── shodan.go        # Client, Options, APIError, doJSON, sanitizeErr
│   ├── api.go           # GetAPIInfo
│   ├── host.go          # SearchHosts, GetHostByIP*, CountHosts, host & facet types
│   ├── internetdb.go    # GetInternetDB
│   ├── scan.go          # RequestScan, GetScanStatus, ListScans
│   ├── alert.go         # ListAlerts, GetAlert, CreateAlert, DeleteAlert
│   ├── dns.go           # GetDomain*, ResolveHostnames, ReverseIPs, MyIP
│   └── *_test.go        # httptest-based API tests
├── docs/                # Generated reference + scripting recipes
├── scripts/             # Build and docs-generation helpers
├── main.go              # CLI entrypoint, usage, signal handling
├── flags.go             # Shared command-flag parser
├── retry.go             # Retry policy for read requests
├── format.go            # Output formatters, input parsing, path validation, context sleep
├── cmd_host.go          # host command
├── cmd_search.go        # search command
├── cmd_count.go         # count command
├── cmd_dns.go           # dns, resolve, reverse commands
├── cmd_info.go          # info, myip, version helpers
├── cmd_internetdb.go    # internetdb command
├── cmd_scan.go          # scan command
├── cmd_alert.go         # alert command
├── main_test.go         # Core CLI unit tests
├── cli_features_test.go # Feature, resume, cancellation, and parser unit tests
├── endpoints_cli_test.go # internetdb, scan, and alert CLI tests
├── Makefile             # Dev & query shortcuts
└── go.mod
```

## Documentation & Community

- [docs/DOCUMENTATION.md](docs/DOCUMENTATION.md): generated reference for all symbols and API contracts.
- [docs/RECIPES.md](docs/RECIPES.md): Bash and PowerShell automation snippets.
- [CHANGELOG.md](CHANGELOG.md): version history.
- [CONTRIBUTING.md](CONTRIBUTING.md): development guidelines.
- [SECURITY.md](SECURITY.md): security policy and reporting.
- [LICENSE](LICENSE): MIT License.
