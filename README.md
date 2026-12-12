# Shodan-Go CLI

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go)](https://go.dev/doc/install)
[![Build](https://github.com/mar0ls/shodan_go/actions/workflows/build.yml/badge.svg)](https://github.com/mar0ls/shodan_go/actions/workflows/build.yml)
[![Test](https://github.com/mar0ls/shodan_go/actions/workflows/test.yml/badge.svg)](https://github.com/mar0ls/shodan_go/actions/workflows/test.yml)
[![Lint](https://img.shields.io/badge/lint-golangci--lint-blue)](.golangci.yml)
[![Release](https://img.shields.io/github/v/release/mar0ls/shodan_go)](https://github.com/mar0ls/shodan_go/releases/latest)

A fast, zero-dependency command-line interface and Go client for the Shodan API.

## Overview

`shodan_go` exposes common Shodan endpoints through a single binary (and an importable Go client at `github.com/mar0ls/shodan_go/api`):
host lookup, paginated search, facet aggregations, count, DNS records, hostname resolution, reverse DNS, account info, and your public IP.

## Features

- Nine commands: `host`, `search`, `count`, `dns`, `resolve`, `reverse`, `info`, `myip`, `version`
- Clean `stdout` for pipes (`jq`, `awk`, CI) with consistent `--format` (`text`, `json`, `ndjson`, `tsv`) and `--out <file>` across commands
- Resumable search pagination (`--page N --all`) with `--max-pages`, `--fail-on-partial`, `--fail-on-empty`, smart retries (`429`/`5xx` + `Retry-After`), and graceful `Ctrl+C` partial saves
- Facet aggregations (`--facets country:10,port:5`) on both `count` (zero credits) and `search`
- Rich `host` output (`Tags`, `Vulns`/CVEs, `--history`, `--minify`) and resilient batch lookups (`--input`, `--continue-on-error`)
- Full DNS pagination (`dns --all-records`) and automatic 100-item batching for `resolve` and `reverse`
- API key read from the environment only, never hardcoded or leaked in error messages

## Requirements

- Go 1.25 or newer (to install or build from source)
- A Shodan API key
- Network access to `https://api.shodan.io`

## Installation

### `go install`

```bash
go install github.com/mar0ls/shodan_go@latest
```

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
not set (except for `--help` and `--version`).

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
| `info [--format text\|json] [--out <file>]` | Show API plan, remaining query/scan credits, and capabilities |
| `host [options] <ip>` | Detailed information (ports, tags, CVEs) for one host IP |
| `host [options] --input <file\|->` | Batch host lookup from file/stdin (`--continue-on-error` supported) |
| `search [options] <query>` | Search hosts by Shodan query (100 results/page) |
| `count [options] <query>` | Count results and facets **without consuming query credits** |
| `dns [options] <domain>` | DNS records and subdomains (`--all-records` paginates all pages) |
| `resolve [options] <hostname> [...]` | Resolve hostnames to IPs (auto-batched in chunks of 100) |
| `reverse [options] <ip> [...]` | Reverse DNS for IPs (auto-batched in chunks of 100) |
| `myip [--format text\|json] [--out <file>]` | Show your public IP as seen by Shodan |
| `version` / `--version` | Show CLI version, commit, and build timestamp |

### Common options

| Option | Supported commands | Description |
|---|---|---|
| `--format F` | all API commands | Output format: `text`, `json` (plus `ndjson` on `search`/`host`, `tsv` on `search`/`resolve`/`reverse`) |
| `--out <file>` | all API commands | Write JSON output to a file (relative or absolute path) |
| `--input <file\|->` | `host`, `resolve`, `reverse` | Read newline-separated targets from file or stdin (`#` comments ignored) |
| `--no-header` | `search`, `resolve`, `reverse` | Suppress header/metadata lines in `text`/`tsv` output |

### Command-specific options

- **`host`**: `--history` (historical banners), `--minify` (open ports + core metadata), `--continue-on-error` (keep going past errors like 404 in `--input` batch mode)
- **`search`**: `--page N` (start page; resumes when combined with `--all`), `--all`, `--max-pages N`, `--facets LIST`, `--fail-on-empty`, `--fail-on-partial`
- **`count`**: `--facets LIST` (e.g. `country:10,port:5`)
- **`dns`**: `--all-records` (paginate all API pages and remove the 50-record cap), `--max-pages N` (requires `--all-records`)

`-h` / `--help` prints usage for the CLI.

### Examples

```bash
# Check plan and credits
./shodan-go info
./shodan-go info --format json

# Host lookup (single IP, JSON, or resilient batch)
./shodan-go host 8.8.8.8
./shodan-go host --format json --history 8.8.8.8
./shodan-go host --input ips.txt --continue-on-error --format ndjson

# Search: single page, facets, all pages, or resume from page 38
./shodan-go search "apache country:PL"
./shodan-go search --facets country:10,port:5 "nginx"
./shodan-go search --page 38 --all --max-pages 5 --out results.json "webcam country:PL"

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

In `--all` mode the CLI applies these safeguards between pages:

- **Rate-limit delay:** 1-second context-aware pause between page requests.
- **Smart retries with backoff:** transient errors (`429 Too Many Requests`, `5xx`, and network failures) are retried up to 3 times (2 s, 4 s, 6 s, honoring `Retry-After`). Permanent errors (`400`, `401`, `403`, `404`) fail fast without wasted retries.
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

Test coverage sits around 90% across both the CLI and `api` packages.

## Project structure

```text
.
├── .github/workflows/   # CI: build matrix, race tests, coverage, lint, docs check, checksummed releases
├── api/                 # Importable Shodan API client (github.com/mar0ls/shodan_go/api)
│   ├── shodan.go        # Client, Options, APIError, doJSON, sanitizeErr
│   ├── api.go           # GetAPIInfo
│   ├── host.go          # SearchHosts, GetHostByIP*, CountHosts, host & facet types
│   ├── dns.go           # GetDomain*, ResolveHostnames, ReverseIPs, MyIP
│   └── *_test.go        # httptest-based API tests
├── docs/                # Generated reference + scripting recipes
├── scripts/             # Build and docs-generation helpers
├── main.go              # CLI entrypoint, usage, signal handling
├── format.go            # Output formatters, input parsing, path validation, context sleep
├── cmd_host.go          # host command
├── cmd_search.go        # search command & retry logic
├── cmd_count.go         # count command
├── cmd_dns.go           # dns, resolve, reverse commands
├── cmd_info.go          # info, myip, version helpers
├── main_test.go         # Core CLI unit tests
├── cli_features_test.go # Feature, resume, cancellation, and parser unit tests
├── Makefile             # Dev & query shortcuts
└── go.mod
```

## Documentation

- [docs/DOCUMENTATION.md](docs/DOCUMENTATION.md): generated reference for all symbols and API contracts.
- [docs/RECIPES.md](docs/RECIPES.md): Bash and PowerShell automation snippets.

## Contributing

Issues and pull requests are welcome. Run `make test`, `make lint`, and `make docs` before opening a PR.
