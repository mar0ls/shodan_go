# Shodan-Go Code Documentation

## Table of contents

1. [Quick start](#quick-start)
2. [Command reference](#command-reference)
3. [API method contracts](#api-method-contracts)
4. [Operation to model mapping](#operation-to-model-mapping)
5. [Error handling & limits](#error-handling--limits)
6. [Package overview](#package-overview)
7. [CLI](#cli)
8. [API Client Core](#api-client-core)
9. [API Models](#api-models)
10. [API Operations](#api-operations)
11. [Other](#other)

---

## Quick start

```go
import shodan "github.com/mar0ls/shodan_go/api"

apiKey := os.Getenv("SHODAN_API_KEY")
client := shodan.NewClient(apiKey)

ctx := context.Background()

info, err := client.GetAPIInfo(ctx)
if err != nil {
    log.Fatal(err)
}

host, err := client.GetHostByIP(ctx, "8.8.8.8")
if err != nil {
    log.Fatal(err)
}
fmt.Println(host.IPString, host.Org)
```

---

## Command reference

| Command | Purpose |
|---------|---------|
| `internetdb [options] <ip> [...]` | Fast free lookup via Shodan InternetDB (no API key or credits required). |
| `info [--format text|json] [--out <file>]` | Show API plan, query/scan credits, and capabilities. |
| `host [options] <ip>` | Fetch detailed host metadata (including tags/CVEs) for one IP address. |
| `host [options] --input <file|->` | Fetch host metadata concurrently (--concurrency N, --continue-on-error, csv/tsv/json). |
| `search [--page N] [--facets LIST] <query>` | Run one paginated search request and print results. |
| `search --all [--page N] [--max-pages M] <query>` | Iterate pages from --page to the last (resumable, consumes query credits). |
| `search --all --fail-on-partial <query>` | Return non-zero when all pages cannot be fetched. |
| `search --format text|json|ndjson|tsv|csv [--fields LIST] <query>` | Output search results in machine-readable formats with optional custom columns. |
| `count [--facets LIST] [--format text|json] [--out <file>] <query>` | Return total matches and optional facet breakdowns without consuming query credits. |
| `dns [--all-records] [--max-pages N] [--format text|json] <domain>` | Fetch DNS records and subdomains (paginated with --all-records). |
| `resolve [--input <file|->] [--format text|json|tsv] <hostname> [...]` | Resolve hostnames in automatic batches of 100. |
| `reverse [--input <file|->] [--format text|json|tsv] <ip> [...]` | Reverse-resolve IPs in automatic batches of 100. |
| `scan <submit|status|list> [...]` | Submit on-demand scans (consumes scan credits), check status, or list scans. |
| `alert <list|info|create|delete> [...]` | Manage Shodan network monitoring alerts for IP/CIDR ranges. |
| `myip [--format text|json] [--out <file>]` | Return your public IP as seen by Shodan. |
| `version / --version` | Print CLI version, commit, and build timestamp. |

---

## API method contracts

| Method | Input | Output | Errors |
|--------|-------|--------|--------|
| `GetAPIInfo(ctx)` | ctx context.Context | *APIInfo | network error, *APIError, JSON decode error |
| `GetInternetDB(ctx, ip)` | ctx context.Context, IPv4/IPv6 string (no API key required) | *InternetDBHost | network error, *APIError, JSON decode error |
| `SearchHosts(ctx, query, page, facets...)` | ctx context.Context, query string, page >= 1, optional facets | *SearchResult | network error, *APIError, JSON decode error |
| `GetHostByIP(ctx, ip)` | ctx context.Context, IPv4/IPv6 as string | *Host | network error, *APIError, JSON decode error |
| `GetHostByIPWithOptions(ctx, ip, opts)` | ctx context.Context, IP string, HostOptions{History, Minify} | *Host | network error, *APIError, JSON decode error |
| `CountHosts(ctx, query, facets...)` | ctx context.Context, query string, optional facets (e.g. country:10) | *CountResult | network error, *APIError, JSON decode error |
| `GetDomain(ctx, domain)` | ctx context.Context, domain string | *DomainInfo | network error, *APIError, JSON decode error |
| `GetDomainPage(ctx, domain, page)` | ctx context.Context, domain string, 1-based page | *DomainInfo | network error, *APIError, JSON decode error |
| `GetDomainAll(ctx, domain, maxPages)` | ctx context.Context, domain string, maxPages (0 = unlimited) | *DomainInfo | network error, *APIError, JSON decode error |
| `ResolveHostnames(ctx, hostnames...)` | ctx context.Context, one or more hostnames (auto-batched by 100) | map[string]string | network error, *APIError, JSON decode error |
| `ReverseIPs(ctx, ips...)` | ctx context.Context, one or more IPs (auto-batched by 100) | map[string][]string | network error, *APIError, JSON decode error |
| `RequestScan(ctx, ips...)` | ctx context.Context, one or more IPs or CIDRs | *ScanSubmitResult | validation error, network error, *APIError, JSON decode error |
| `GetScanStatus(ctx, id)` | ctx context.Context, scan ID | *ScanStatus | validation error, network error, *APIError, JSON decode error |
| `ListScans(ctx)` | ctx context.Context | *ScanListResult | network error, *APIError, JSON decode error |
| `ListAlerts(ctx)` | ctx context.Context | []Alert | network error, *APIError, JSON decode error |
| `GetAlert(ctx, id)` | ctx context.Context, alert ID | *Alert | validation error, network error, *APIError, JSON decode error |
| `CreateAlert(ctx, name, ips, expires)` | ctx context.Context, name, IPs/CIDRs, optional expires seconds | *Alert | validation error, network error, *APIError, JSON decode error |
| `DeleteAlert(ctx, id)` | ctx context.Context, alert ID | error | validation error, network error, *APIError |
| `MyIP(ctx)` | ctx context.Context | string | network error, *APIError, JSON decode error |

---

## Operation to model mapping

| Operation | Main models involved |
|-----------|-----------------------|
| `GetAPIInfo()` | APIInfo |
| `GetInternetDB()` | InternetDBHost |
| `SearchHosts()` | SearchResult, Host, FacetCount |
| `GetHostByIP() / GetHostByIPWithOptions()` | Host, HostOptions, HostLocation, HostHTTP, Meta |
| `CountHosts()` | CountResult, FacetCount |
| `GetDomain() / GetDomainPage() / GetDomainAll()` | DomainInfo, DNSRecord |
| `ResolveHostnames()` | map[string]string |
| `ReverseIPs()` | map[string][]string |
| `RequestScan() / GetScanStatus() / ListScans()` | ScanSubmitResult, ScanStatus, ScanListResult |
| `ListAlerts() / GetAlert() / CreateAlert() / DeleteAlert()` | Alert, AlertFilters, CreateAlertRequest |
| `MyIP()` | string |

---

## Error handling & limits

- All API calls return typed `*shodan.APIError` errors (including Shodan's JSON error message and `Retry-After` header) for non-200 responses.
- All errors include operation context: `GetAPIInfo: shodan API error: 401 Unauthorized: Invalid API key`.
- Network errors are sanitized: the API key is **never** included in error messages.
- Search pagination uses 100 results per page; `--all` resumes from `--page N` and preserves partial results on error or `Ctrl+C`.
- `search`, `host`, and `internetdb` make up to 3 attempts on transient errors (`429`, `5xx`, network failures) and respect `Retry-After`; requests that change state are never retried.
- CLI exits early when `SHODAN_API_KEY` is missing (except for `internetdb`, `--help`, and `--version`).
- `--out` path is sanitized: absolute paths and relative paths are allowed, but upward traversal (`..`) is rejected.

### Security notes

| Concern | Mitigation |
|---------|------------|
| API key in URLs | Encoded via `url.Values`, never raw in `fmt.Sprintf` |
| API key in error logs | Stripped by `sanitizeErr` via `*url.Error` unwrap |
| IP / domain path injection | Input encoded with `url.PathEscape` before use in URL |
| Hostile banner/DNS data | Control characters removed from text/tsv/csv output; CSV formula prefixes neutralized; json/ndjson unchanged |
| Output path traversal | `filepath.Clean` + dotdot traversal check (absolute paths allowed) |
| Context / timeout | Every HTTP call uses `context.Context` + configurable timeout (30 s default) and signal cancellation |

- Example (`SHODAN_API_KEY` missing): `SHODAN_API_KEY environment variable not set`.
- Example (API non-200): `GetHostByIP 8.8.8.8: shodan API error: 404 Not Found: No information available for that IP.`.

---

## Package overview

### `main`

Command main is a CLI for querying Shodan host, search, DNS, InternetDB, scan, alert, and account endpoints.

### `shodan`

Package shodan provides a small client for the Shodan API.

---

## CLI

| Symbol | Source | Description |
|--------|--------|-------------|
| `runAlertWithIO()` | `cmd_alert.go` | runAlertWithIO dispatches network alert subcommands: list, info, create, delete. |
| `countOptions` | `cmd_count.go` | countOptions stores parsed flags and query text for the count command. |
| `parseCountArgs()` | `cmd_count.go` | parseCountArgs parses flags and query tokens for the count command. |
| `runCount()` | `cmd_count.go` | runCount prints the number of results (and optional facet aggregations) for a query |
| `dnsOptions` | `cmd_dns.go` | dnsOptions stores parsed flags and target domain for the dns command. |
| `parseDNSArgs()` | `cmd_dns.go` | parseDNSArgs parses flags and domain argument for the dns command. |
| `runDNS()` | `cmd_dns.go` | runDNS prints DNS records and subdomains for a domain. |
| `batchLookupOptions` | `cmd_dns.go` | batchLookupOptions stores shared options for resolve and reverse commands. |
| `runResolveWithIO()` | `cmd_dns.go` | runResolveWithIO resolves hostnames to IP addresses from args and/or --input. |
| `runReverseWithIO()` | `cmd_dns.go` | runReverseWithIO performs reverse DNS lookup for IPs from args and/or --input. |
| `hostOptions` | `cmd_host.go` | hostOptions stores parsed flags and targets for the host command. |
| `parseHostArgs()` | `cmd_host.go` | parseHostArgs parses flags and positional IP argument(s) for the host command. |
| `runHostWithIO()` | `cmd_host.go` | runHostWithIO fetches and prints details for one IP or many via --input. |
| `runInfo()` | `cmd_info.go` | runInfo displays Shodan API account plan, credits, and capabilities. |
| `runMyIP()` | `cmd_info.go` | runMyIP prints the caller's public IP address. |
| `resolveBuildInfo()` | `cmd_info.go` | resolveBuildInfo fills the values that -ldflags left unset from the module build |
| `formatVersion()` | `cmd_info.go` | formatVersion formats build version metadata injected via -ldflags. |
| `internetDBOptions` | `cmd_internetdb.go` | internetDBOptions stores parsed flags and targets for the internetdb command. |
| `parseInternetDBArgs()` | `cmd_internetdb.go` | parseInternetDBArgs parses flags and target IP(s) for the internetdb command. |
| `runInternetDBWithIO()` | `cmd_internetdb.go` | runInternetDBWithIO queries Shodan InternetDB for one or more IPs without an API key. |
| `runScanWithIO()` | `cmd_scan.go` | runScanWithIO dispatches on-demand scan subcommands: submit, status, list. |
| `searchOptions` | `cmd_search.go` | searchOptions stores parsed flags and query text for the search command. |
| `searchOutput` | `cmd_search.go` | searchOutput is the JSON snapshot written to --out and --format json. |
| `parseSearchArgs()` | `cmd_search.go` | parseSearchArgs accepts flags in any order, then treats remaining tokens as query text. |
| `fetchPageWithRetry()` | `cmd_search.go` | fetchPageWithRetry fetches a single search page with the retry policy of withRetry. |
| `runSearch()` | `cmd_search.go` | runSearch executes a paginated host search and optionally exports JSON. |
| `flagDef` | `flags.go` | flagDef describes one command flag: a switch sets on, any other flag passes its value to set. |
| `flagSet` | `flags.go` | flagSet maps flag names, without leading dashes, to their definitions. |
| `parseFlags()` | `flags.go` | parseFlags applies the flags found anywhere in args and returns the positional |
| `validateOutPath()` | `format.go` | validateOutPath rejects relative paths that climb above the current directory. |
| `writeJSON()` | `format.go` | writeJSON encodes payload as indented JSON followed by a newline. |
| `writeJSONFile()` | `format.go` | writeJSONFile validates path and writes payload as indented JSON with 0600 permissions. |
| `parseFieldsFlag()` | `format.go` | parseFieldsFlag parses and validates a comma-separated --fields list against allowed names. |
| `hostFieldValue()` | `format.go` | hostFieldValue extracts a named field from a Shodan Host as a string. |
| `internetDBFieldValue()` | `format.go` | internetDBFieldValue extracts a named field from an InternetDBHost as a string. |
| `writeTabular()` | `format.go` | writeTabular renders headers and rows as either TSV or RFC 4180 CSV. |
| `formatFacetsText()` | `format.go` | formatFacetsText prints aggregated facet buckets in sorted facet-name order. |
| `formatLine()` | `format.go` | formatLine builds one readable console row for search results. |
| `sleepContext()` | `format.go` | sleepContext waits for duration d or returns early if ctx is canceled. |
| `runConcurrent()` | `format.go` | runConcurrent executes fn across items with up to concurrency workers, preserving input order. |
| `run()` | `main.go` | run executes the CLI given arguments, environment lookup, IO streams, and client factory. |
| `main()` | `main.go` | main dispatches CLI commands with signal-aware cancellation. |
| `withRetry()` | `retry.go` | withRetry runs a read request, retrying transient failures up to maxRetries attempts. |

### `runAlertWithIO()`

runAlertWithIO dispatches network alert subcommands: list, info, create, delete.

### `countOptions`

countOptions stores parsed flags and query text for the count command.

### `parseCountArgs()`

parseCountArgs parses flags and query tokens for the count command.

### `runCount()`

runCount prints the number of results (and optional facet aggregations) for a query
without consuming query credits.

### `dnsOptions`

dnsOptions stores parsed flags and target domain for the dns command.

### `parseDNSArgs()`

parseDNSArgs parses flags and domain argument for the dns command.

### `runDNS()`

runDNS prints DNS records and subdomains for a domain.
Accepts --all-records to fetch all API pages and print all records without the default cap.

### `batchLookupOptions`

batchLookupOptions stores shared options for resolve and reverse commands.

### `runResolveWithIO()`

runResolveWithIO resolves hostnames to IP addresses from args and/or --input.

### `runReverseWithIO()`

runReverseWithIO performs reverse DNS lookup for IPs from args and/or --input.

### `hostOptions`

hostOptions stores parsed flags and targets for the host command.

### `parseHostArgs()`

parseHostArgs parses flags and positional IP argument(s) for the host command.

### `runHostWithIO()`

runHostWithIO fetches and prints details for one IP or many via --input.

### `runInfo()`

runInfo displays Shodan API account plan, credits, and capabilities.

### `runMyIP()`

runMyIP prints the caller's public IP address.

### `resolveBuildInfo()`

resolveBuildInfo fills the values that -ldflags left unset from the module build
information, so that "go install" builds report their version.

### `formatVersion()`

formatVersion formats build version metadata injected via -ldflags.

### `internetDBOptions`

internetDBOptions stores parsed flags and targets for the internetdb command.

### `parseInternetDBArgs()`

parseInternetDBArgs parses flags and target IP(s) for the internetdb command.

### `runInternetDBWithIO()`

runInternetDBWithIO queries Shodan InternetDB for one or more IPs without an API key.

### `runScanWithIO()`

runScanWithIO dispatches on-demand scan subcommands: submit, status, list.

### `searchOptions`

searchOptions stores parsed flags and query text for the search command.

### `searchOutput`

searchOutput is the JSON snapshot written to --out and --format json.

### `parseSearchArgs()`

parseSearchArgs accepts flags in any order, then treats remaining tokens as query text.

### `fetchPageWithRetry()`

fetchPageWithRetry fetches a single search page with the retry policy of withRetry.

### `runSearch()`

runSearch executes a paginated host search and optionally exports JSON.
pagePause is the delay between page fetches in --all mode (pass 0 in tests).
retryBase is the base delay between retries (pass 0 in tests).

### `flagDef`

flagDef describes one command flag: a switch sets on, any other flag passes its value to set.

### `flagSet`

flagSet maps flag names, without leading dashes, to their definitions.

### `parseFlags()`

parseFlags applies the flags found anywhere in args and returns the positional
arguments. Flags take one or two dashes, and values may follow as "--name value"
or "--name=value".

### `validateOutPath()`

validateOutPath rejects relative paths that climb above the current directory.
Absolute paths (e.g. /tmp/results.json) and other relative paths are accepted.

### `writeJSON()`

writeJSON encodes payload as indented JSON followed by a newline.

### `writeJSONFile()`

writeJSONFile validates path and writes payload as indented JSON with 0600 permissions.

### `parseFieldsFlag()`

parseFieldsFlag parses and validates a comma-separated --fields list against allowed names.

### `hostFieldValue()`

hostFieldValue extracts a named field from a Shodan Host as a string.

### `internetDBFieldValue()`

internetDBFieldValue extracts a named field from an InternetDBHost as a string.

### `writeTabular()`

writeTabular renders headers and rows as either TSV or RFC 4180 CSV.

### `formatFacetsText()`

formatFacetsText prints aggregated facet buckets in sorted facet-name order.

### `formatLine()`

formatLine builds one readable console row for search results.

### `sleepContext()`

sleepContext waits for duration d or returns early if ctx is canceled.

### `runConcurrent()`

runConcurrent executes fn across items with up to concurrency workers, preserving input order.
When continueOnError is false, the first error cancels remaining work.

### `run()`

run executes the CLI given arguments, environment lookup, IO streams, and client factory.

### `main()`

main dispatches CLI commands with signal-aware cancellation.

### `withRetry()`

withRetry runs a read request, retrying transient failures up to maxRetries attempts.
Non-retryable API errors (4xx except 429) and canceled contexts fail immediately.
The wait is baseDelay times the attempt number, or Retry-After when that is longer;
pass 0 to skip waiting (tests). Do not use it for requests that change state.

---

## API Client Core

| Symbol | Source | Description |
|--------|--------|-------------|
| `APIError` | `api/shodan.go` | APIError represents an HTTP error returned by the Shodan API. |
| `IsRetryableError()` | `api/shodan.go` | IsRetryableError reports whether an error returned by Client methods is transient |
| `Option` | `api/shodan.go` | Option configures a Client. |
| `WithBaseURL()` | `api/shodan.go` | WithBaseURL overrides the default API base URL. Primarily used in tests. |
| `WithInternetDBURL()` | `api/shodan.go` | WithInternetDBURL overrides the default InternetDB base URL. Primarily used in tests. |
| `WithHTTPClient()` | `api/shodan.go` | WithHTTPClient overrides the underlying *http.Client used for API requests. |
| `WithTimeout()` | `api/shodan.go` | WithTimeout configures the HTTP client timeout for API requests. |
| `WithUserAgent()` | `api/shodan.go` | WithUserAgent sets the User-Agent header sent with every API request. |
| `Client` | `api/shodan.go` | Client holds API key and shared HTTP client config. |
| `NewClient()` | `api/shodan.go` | NewClient returns a Client with a 30 s HTTP timeout. |

### `APIError`

APIError represents an HTTP error returned by the Shodan API.

### `IsRetryableError()`

IsRetryableError reports whether an error returned by Client methods is transient
and worth retrying (429/5xx API errors or network failures when the context is still active).

### `Option`

Option configures a Client.

### `WithBaseURL()`

WithBaseURL overrides the default API base URL. Primarily used in tests.

### `WithInternetDBURL()`

WithInternetDBURL overrides the default InternetDB base URL. Primarily used in tests.

### `WithHTTPClient()`

WithHTTPClient overrides the underlying *http.Client used for API requests.

### `WithTimeout()`

WithTimeout configures the HTTP client timeout for API requests.

### `WithUserAgent()`

WithUserAgent sets the User-Agent header sent with every API request.

### `Client`

Client holds API key and shared HTTP client config.

### `NewClient()`

NewClient returns a Client with a 30 s HTTP timeout.

---

## API Models

| Symbol | Source | Description |
|--------|--------|-------------|
| `AlertFilters` | `api/alert.go` | AlertFilters specifies the IP addresses or CIDR ranges monitored by a network alert. |
| `Alert` | `api/alert.go` | Alert represents a Shodan network monitoring alert. |
| `CreateAlertRequest` | `api/alert.go` | CreateAlertRequest is the JSON payload sent to POST /shodan/alert. |
| `APIInfo` | `api/api.go` | APIInfo contains account credits and plan capabilities. |
| `DomainInfo` | `api/dns.go` | DomainInfo contains DNS records and subdomains for a domain. |
| `DNSRecord` | `api/dns.go` | DNSRecord is a single DNS entry returned by the domain lookup endpoint. |
| `HostLocation` | `api/host.go` | HostLocation describes geographic metadata for a host. |
| `HostHTTP` | `api/host.go` | HostHTTP is a small subset of HTTP metadata returned by Shodan. |
| `Meta` | `api/host.go` | Meta stores scan metadata embedded under _shodan. |
| `Host` | `api/host.go` | Host represents one service banner/record returned by search and lookup APIs. |
| `VulnSet` | `api/host.go` | VulnSet holds the vulnerabilities of a host, keyed by ID. Search banners return |
| `HostOptions` | `api/host.go` | HostOptions configures optional query parameters for host lookups. |
| `FacetCount` | `api/host.go` | FacetCount represents one bucket in aggregated facet results. |
| `SearchResult` | `api/host.go` | SearchResult is the paginated response returned by host search. |
| `CountResult` | `api/host.go` | CountResult holds the total number of results for a search query. |
| `InternetDBHost` | `api/internetdb.go` | InternetDBHost contains fast host enrichment data from Shodan InternetDB. |
| `ScanSubmitResult` | `api/scan.go` | ScanSubmitResult is returned by POST /shodan/scan when submitting an on-demand scan. |
| `ScanStatus` | `api/scan.go` | ScanStatus describes the progress and metadata of an on-demand scan. |
| `ScanListResult` | `api/scan.go` | ScanListResult contains previously submitted on-demand scans. |

### `AlertFilters`

AlertFilters specifies the IP addresses or CIDR ranges monitored by a network alert.

### `Alert`

Alert represents a Shodan network monitoring alert.

### `CreateAlertRequest`

CreateAlertRequest is the JSON payload sent to POST /shodan/alert.

### `APIInfo`

APIInfo contains account credits and plan capabilities.

### `DomainInfo`

DomainInfo contains DNS records and subdomains for a domain.

### `DNSRecord`

DNSRecord is a single DNS entry returned by the domain lookup endpoint.

### `HostLocation`

HostLocation describes geographic metadata for a host.

### `HostHTTP`

HostHTTP is a small subset of HTTP metadata returned by Shodan.

### `Meta`

Meta stores scan metadata embedded under _shodan.

### `Host`

Host represents one service banner/record returned by search and lookup APIs.

### `VulnSet`

VulnSet holds the vulnerabilities of a host, keyed by ID. Search banners return
an object with details such as "cvss" and "verified", which are kept verbatim;
host lookups return an array of IDs, so their details are nil.

### `HostOptions`

HostOptions configures optional query parameters for host lookups.

### `FacetCount`

FacetCount represents one bucket in aggregated facet results.

### `SearchResult`

SearchResult is the paginated response returned by host search.

### `CountResult`

CountResult holds the total number of results for a search query.

### `InternetDBHost`

InternetDBHost contains fast host enrichment data from Shodan InternetDB.
InternetDB does not require an API key or query credits.

### `ScanSubmitResult`

ScanSubmitResult is returned by POST /shodan/scan when submitting an on-demand scan.

### `ScanStatus`

ScanStatus describes the progress and metadata of an on-demand scan.

### `ScanListResult`

ScanListResult contains previously submitted on-demand scans.

---

## API Operations

| Symbol | Source | Description |
|--------|--------|-------------|
| `ListAlerts()` | `api/alert.go` | ListAlerts returns all active network alerts configured on the account. |
| `GetAlert()` | `api/alert.go` | GetAlert fetches details for a single network alert by ID. |
| `CreateAlert()` | `api/alert.go` | CreateAlert creates a new network monitoring alert for the given IPs or CIDR ranges. |
| `DeleteAlert()` | `api/alert.go` | DeleteAlert removes an existing network monitoring alert by ID. |
| `GetAPIInfo()` | `api/api.go` | GetAPIInfo returns account limits and subscription-related fields. |
| `GetDomain()` | `api/dns.go` | GetDomain looks up the first page of subdomains and DNS records for a domain. |
| `GetDomainPage()` | `api/dns.go` | GetDomainPage fetches a specific page (1-based) of DNS records for a domain. |
| `GetDomainAll()` | `api/dns.go` | GetDomainAll fetches paginated DNS records for a domain until DomainInfo.More is false |
| `ResolveHostnames()` | `api/dns.go` | ResolveHostnames resolves one or more hostnames to IP addresses, automatically |
| `ReverseIPs()` | `api/dns.go` | ReverseIPs performs reverse DNS lookup for one or more IP addresses, automatically |
| `MyIP()` | `api/dns.go` | MyIP returns the public IP address of the caller as seen by Shodan. |
| `SearchHosts()` | `api/host.go` | SearchHosts runs /shodan/host/search with query, page number, and optional facets |
| `GetHostByIP()` | `api/host.go` | GetHostByIP fetches detailed host information for a specific IP. |
| `GetHostByIPWithOptions()` | `api/host.go` | GetHostByIPWithOptions fetches host information for a specific IP with optional |
| `CountHosts()` | `api/host.go` | CountHosts returns the number of results for a query without consuming query credits. |
| `GetInternetDB()` | `api/internetdb.go` | GetInternetDB queries Shodan InternetDB for open ports, CPEs, hostnames, tags, |
| `RequestScan()` | `api/scan.go` | RequestScan submits one or more IPs or CIDR ranges for on-demand scanning. |
| `GetScanStatus()` | `api/scan.go` | GetScanStatus returns the current status of a previously submitted on-demand scan. |
| `ListScans()` | `api/scan.go` | ListScans returns the list of on-demand scans previously submitted by the account. |

### `ListAlerts()`

ListAlerts returns all active network alerts configured on the account.

### `GetAlert()`

GetAlert fetches details for a single network alert by ID.

### `CreateAlert()`

CreateAlert creates a new network monitoring alert for the given IPs or CIDR ranges.

### `DeleteAlert()`

DeleteAlert removes an existing network monitoring alert by ID.

### `GetAPIInfo()`

GetAPIInfo returns account limits and subscription-related fields.

### `GetDomain()`

GetDomain looks up the first page of subdomains and DNS records for a domain.
Requires a paid Shodan API plan; free keys return 403.

### `GetDomainPage()`

GetDomainPage fetches a specific page (1-based) of DNS records for a domain.

### `GetDomainAll()`

GetDomainAll fetches paginated DNS records for a domain until DomainInfo.More is false
or maxPages is reached (maxPages <= 0 fetches all available pages).

### `ResolveHostnames()`

ResolveHostnames resolves one or more hostnames to IP addresses, automatically
batching requests into chunks of up to 100 hostnames.
Returns a map of hostname -> IP string.

### `ReverseIPs()`

ReverseIPs performs reverse DNS lookup for one or more IP addresses, automatically
batching requests into chunks of up to 100 IPs.
Returns a map of IP -> list of hostnames.

### `MyIP()`

MyIP returns the public IP address of the caller as seen by Shodan.

### `SearchHosts()`

SearchHosts runs /shodan/host/search with query, page number, and optional facets
(e.g. "country:10", "port:5").

### `GetHostByIP()`

GetHostByIP fetches detailed host information for a specific IP.

### `GetHostByIPWithOptions()`

GetHostByIPWithOptions fetches host information for a specific IP with optional
history and minify query parameters.

### `CountHosts()`

CountHosts returns the number of results for a query without consuming query credits.
Optionally accepts facet specifications (e.g. "country", "country:10", "port:5")
to include aggregations.

### `GetInternetDB()`

GetInternetDB queries Shodan InternetDB for open ports, CPEs, hostnames, tags,
and known CVEs for an IP address without requiring an API key or credits.

### `RequestScan()`

RequestScan submits one or more IPs or CIDR ranges for on-demand scanning.
Consumes scan credits according to the number of IPs submitted.

### `GetScanStatus()`

GetScanStatus returns the current status of a previously submitted on-demand scan.

### `ListScans()`

ListScans returns the list of on-demand scans previously submitted by the account.

---

## Other

| Symbol | Source | Description |
|--------|--------|-------------|
| `runAlertList()` | `cmd_alert.go` | runAlertList prints all network alerts on the account. |
| `runAlertInfo()` | `cmd_alert.go` | runAlertInfo prints one network alert by ID. |
| `runAlertCreate()` | `cmd_alert.go` | runAlertCreate creates a network alert for IPs or CIDR ranges from args and/or --input. |
| `runAlertDelete()` | `cmd_alert.go` | runAlertDelete removes one network alert by ID. |
| `formatAlertText()` | `cmd_alert.go` | formatAlertText prints alert details in text form. |
| `parseBatchLookupArgs()` | `cmd_dns.go` | parseBatchLookupArgs parses flags and targets shared by resolve and reverse. |
| `formatHostText()` | `cmd_host.go` | formatHostText prints host lookup details in text form. |
| `simpleFormatOptions` | `cmd_info.go` | simpleFormatOptions stores flags for commands that only take --format and --out. |
| `parseFormatOutArgs()` | `cmd_info.go` | parseFormatOutArgs parses --format and --out and returns the positional arguments. |
| `parseSimpleFormatArgs()` | `cmd_info.go` | parseSimpleFormatArgs parses --format and --out, rejecting positional arguments. |
| `formatInternetDBText()` | `cmd_internetdb.go` | formatInternetDBText prints an InternetDB record in text form. |
| `runScanSubmit()` | `cmd_scan.go` | runScanSubmit submits IPs or CIDR ranges for scanning (consumes scan credits). |
| `runScanStatus()` | `cmd_scan.go` | runScanStatus prints the status of one scan by ID. |
| `runScanList()` | `cmd_scan.go` | runScanList prints previously submitted scans. |
| `switchFlag()` | `flags.go` | switchFlag sets target when the flag is present. |
| `valueFlag()` | `flags.go` | valueFlag passes the flag value to set. |
| `stringFlag()` | `flags.go` | stringFlag stores the value as given. |
| `intFlag()` | `flags.go` | intFlag stores an integer that must be at least minimum. |
| `formatFlag()` | `flags.go` | formatFlag stores an output format that must be one of allowed. |
| `inputFlag()` | `flags.go` | inputFlag stores the --input source, which may be given only once. |
| `fieldsFlag()` | `flags.go` | fieldsFlag stores a --fields column list validated against allowed. |
| `facetsFlag()` | `flags.go` | facetsFlag appends comma-separated facets; the flag may be repeated. |
| `normalizeFormat()` | `format.go` | normalizeFormat validates raw against the allowed output format list. |
| `splitFacetsFlag()` | `format.go` | splitFacetsFlag splits a comma-separated facets argument into trimmed non-empty entries. |
| `formatIntSlice()` | `format.go` | formatIntSlice joins integers with commas for tabular output. |
| `dedupeValues()` | `format.go` | dedupeValues removes duplicate items while preserving first-seen order. |
| `readInputValues()` | `format.go` | readInputValues reads newline-separated values from a file or stdin ("-"). |
| `sanitizeText()` | `format.go` | sanitizeText makes remote data safe to print. Banner and DNS strings are chosen |
| `printLine()` | `format.go` | printLine formats one line of text output and sanitizes it. |
| `sanitizeTSVField()` | `format.go` | sanitizeTSVField keeps a value on one line and inside its TSV column. |
| `sanitizeCSVField()` | `format.go` | sanitizeCSVField also quotes values that a spreadsheet would run as a formula. |
| `batchError()` | `format.go` | batchError returns the error that stopped a batch: the first one that is not a |
| `init()` | `main.go` | init builds the CLI usage text using the current binary name. |
| `mainExit()` | `main.go` | mainExit runs the CLI with signal handling and returns the process exit code. |
| `IDs()` | `api/host.go` | IDs returns the vulnerability IDs in sorted order. |
| `UnmarshalJSON()` | `api/host.go` | UnmarshalJSON accepts either an array of IDs or an object keyed by ID. |
| `MarshalJSON()` | `api/host.go` | MarshalJSON writes the shape Shodan sent: an object when details are present, |
| `ValueString()` | `api/host.go` | ValueString returns the facet bucket value formatted as a string. |
| `joinFacets()` | `api/host.go` | joinFacets normalizes facet specifications (e.g. "country", "org:10") into a |
| `Error()` | `api/shodan.go` | Error formats the HTTP status and optional Shodan error message. |
| `IsRetryable()` | `api/shodan.go` | IsRetryable reports whether the error represents a transient HTTP condition |
| `sanitizeErr()` | `api/shodan.go` | sanitizeErr strips the URL (which may contain the API key) from net/http URL errors. |
| `parseRetryAfter()` | `api/shodan.go` | parseRetryAfter parses an HTTP Retry-After header (seconds or HTTP-date). |
| `buildAPIURL()` | `api/shodan.go` | buildAPIURL builds an authenticated Shodan API URL with key query parameter. |
| `doJSON()` | `api/shodan.go` | doJSON performs a GET request to the Shodan API and decodes the JSON response into dst. |
| `doPostFormJSON()` | `api/shodan.go` | doPostFormJSON submits an application/x-www-form-urlencoded POST request to the Shodan API. |
| `doPostJSON()` | `api/shodan.go` | doPostJSON submits an application/json POST request to the Shodan API. |
| `doDelete()` | `api/shodan.go` | doDelete performs a DELETE request to the Shodan API. |
| `doRequestJSON()` | `api/shodan.go` | doRequestJSON executes an HTTP request, normalizes Shodan API errors, and optionally decodes JSON. |

### `runAlertList()`

runAlertList prints all network alerts on the account.

### `runAlertInfo()`

runAlertInfo prints one network alert by ID.

### `runAlertCreate()`

runAlertCreate creates a network alert for IPs or CIDR ranges from args and/or --input.

### `runAlertDelete()`

runAlertDelete removes one network alert by ID.

### `formatAlertText()`

formatAlertText prints alert details in text form.

### `parseBatchLookupArgs()`

parseBatchLookupArgs parses flags and targets shared by resolve and reverse.

### `formatHostText()`

formatHostText prints host lookup details in text form.

### `simpleFormatOptions`

simpleFormatOptions stores flags for commands that only take --format and --out.

### `parseFormatOutArgs()`

parseFormatOutArgs parses --format and --out and returns the positional arguments.

### `parseSimpleFormatArgs()`

parseSimpleFormatArgs parses --format and --out, rejecting positional arguments.

### `formatInternetDBText()`

formatInternetDBText prints an InternetDB record in text form.

### `runScanSubmit()`

runScanSubmit submits IPs or CIDR ranges for scanning (consumes scan credits).

### `runScanStatus()`

runScanStatus prints the status of one scan by ID.

### `runScanList()`

runScanList prints previously submitted scans.

### `switchFlag()`

switchFlag sets target when the flag is present.

### `valueFlag()`

valueFlag passes the flag value to set.

### `stringFlag()`

stringFlag stores the value as given.

### `intFlag()`

intFlag stores an integer that must be at least minimum.

### `formatFlag()`

formatFlag stores an output format that must be one of allowed.

### `inputFlag()`

inputFlag stores the --input source, which may be given only once.

### `fieldsFlag()`

fieldsFlag stores a --fields column list validated against allowed.

### `facetsFlag()`

facetsFlag appends comma-separated facets; the flag may be repeated.

### `normalizeFormat()`

normalizeFormat validates raw against the allowed output format list.

### `splitFacetsFlag()`

splitFacetsFlag splits a comma-separated facets argument into trimmed non-empty entries.

### `formatIntSlice()`

formatIntSlice joins integers with commas for tabular output.

### `dedupeValues()`

dedupeValues removes duplicate items while preserving first-seen order.

### `readInputValues()`

readInputValues reads newline-separated values from a file or stdin ("-").
Empty lines and lines starting with "#" are ignored.

### `sanitizeText()`

sanitizeText makes remote data safe to print. Banner and DNS strings are chosen
by whoever runs the scanned host: tabs and line breaks become spaces, and other
control characters (terminal escapes, bidi overrides) are removed.

### `printLine()`

printLine formats one line of text output and sanitizes it.

### `sanitizeTSVField()`

sanitizeTSVField keeps a value on one line and inside its TSV column.

### `sanitizeCSVField()`

sanitizeCSVField also quotes values that a spreadsheet would run as a formula.

### `batchError()`

batchError returns the error that stopped a batch: the first one that is not a
cancellation, so that the failure which canceled the other workers is reported.

### `init()`

init builds the CLI usage text using the current binary name.

### `mainExit()`

mainExit runs the CLI with signal handling and returns the process exit code.

### `IDs()`

IDs returns the vulnerability IDs in sorted order.

### `UnmarshalJSON()`

UnmarshalJSON accepts either an array of IDs or an object keyed by ID.

### `MarshalJSON()`

MarshalJSON writes the shape Shodan sent: an object when details are present,
otherwise an array of IDs.

### `ValueString()`

ValueString returns the facet bucket value formatted as a string.

### `joinFacets()`

joinFacets normalizes facet specifications (e.g. "country", "org:10") into a
comma-separated Shodan facets query parameter.

### `Error()`

Error formats the HTTP status and optional Shodan error message.

### `IsRetryable()`

IsRetryable reports whether the error represents a transient HTTP condition
(429 Too Many Requests or 5xx server error).

### `sanitizeErr()`

sanitizeErr strips the URL (which may contain the API key) from net/http URL errors.

### `parseRetryAfter()`

parseRetryAfter parses an HTTP Retry-After header (seconds or HTTP-date).

### `buildAPIURL()`

buildAPIURL builds an authenticated Shodan API URL with key query parameter.

### `doJSON()`

doJSON performs a GET request to the Shodan API and decodes the JSON response into dst.

### `doPostFormJSON()`

doPostFormJSON submits an application/x-www-form-urlencoded POST request to the Shodan API.

### `doPostJSON()`

doPostJSON submits an application/json POST request to the Shodan API.

### `doDelete()`

doDelete performs a DELETE request to the Shodan API.

### `doRequestJSON()`

doRequestJSON executes an HTTP request, normalizes Shodan API errors, and optionally decodes JSON.

---

