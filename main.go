// Command main is a CLI for querying Shodan host, search, DNS, InternetDB, scan, alert, and account endpoints.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

var usage string

// init builds the CLI usage text using the current binary name.
func init() {
	bin := filepath.Base(os.Args[0])
	usage = fmt.Sprintf(`Usage:
  %s internetdb [options] <ip> [...]   - free fast lookup via Shodan InternetDB (no API key required)
  %s host [options] <ip>               - details for a specific host
  %s host [options] --input <file|->   - details for hosts from file/stdin
  %s search [options] <query>          - host search (100 results/page)
  %s count [options] <query>           - count results without using credits
  %s dns [options] <domain>            - DNS records and subdomains
  %s resolve [options] <hostname> [...] - resolve hostnames to IPs
  %s reverse [options] <ip> [...]      - reverse DNS lookup for IPs
  %s scan <submit|status|list> [...]   - manage on-demand scans (uses scan credits)
  %s alert <list|info|create|delete>   - manage network monitoring alerts
  %s info [options]                    - show API plan and remaining credits
  %s myip [options]                    - show your public IP
  %s version                           - show CLI version information

Common options (supported by most commands):
  --format F          output format (text, json, ndjson, tsv, csv — command-dependent)
  --fields LIST       comma-separated columns for tsv/csv output (search, host, internetdb)
  --out <file>        save JSON output to a file (relative or absolute path)
  --input <file|->    read targets from file or stdin (host, internetdb, resolve, reverse, scan, alert)
  --no-header         suppress metadata/header lines in text/tsv/csv output

Host & InternetDB options:
  --concurrency N     concurrent workers for batch lookups (default: 1 for host, 4 for internetdb)
  --continue-on-error keep processing remaining IPs on error in batch mode
  --history           include historical banners (host only)
  --minify            return only open ports and basic host info (host only)

Search options:
  --page N            fetch starting at page N (default: 1; resumes with --all)
  --all               fetch all pages from --page to the last (consumes credits)
  --max-pages N       cap pages fetched in --all mode (requires --all)
  --facets LIST       comma-separated facets (e.g. country:10,port:5)
  --fail-on-empty     return non-zero exit when no matches are found
  --fail-on-partial   return non-zero exit when --all cannot fetch every page

Count options:
  --facets LIST       comma-separated facets (e.g. country:10,org:5)

DNS options:
  --all-records       fetch all API pages and print all records without the 50-record cap
  --max-pages N       cap DNS pages fetched with --all-records

General flags:
  -h, --help          show this help message
  -v, --version       show CLI version information

Examples:
  %s internetdb 1.1.1.1 8.8.8.8
  %s internetdb --input ips.txt --concurrency 8 --format csv --continue-on-error
  %s info
  %s host --format json 8.8.8.8
  %s search --format csv --fields ip_str,port,org,vulns "apache country:PL"
  %s count --facets country:10,port:5 "nginx"
  %s dns --all-records example.com
  %s scan submit 8.8.8.8
  %s alert create --name "Prod" 198.20.69.0/24`,
		bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin,
		bin, bin, bin, bin, bin, bin, bin, bin, bin)
}

// run executes the CLI given arguments, environment lookup, IO streams, and client factory.
func run(
	ctx context.Context,
	args []string,
	getEnv func(string) string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	newClient func(string) *shodan.Client,
	pagePause, retryBase time.Duration,
) error {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			_, _ = fmt.Fprintln(stdout, usage)
			return nil
		}
	}

	if len(args) == 0 {
		return fmt.Errorf("%s", usage)
	}

	cmd := args[0]
	cmdArgs := args[1:]

	if cmd == "version" || cmd == "-v" || cmd == "--version" {
		_, _ = fmt.Fprintln(stdout, formatVersion())
		return nil
	}

	// internetdb does not require a Shodan API key.
	if cmd == "internetdb" {
		s := newClient(getEnv("SHODAN_API_KEY"))
		return runInternetDBWithIO(ctx, s, cmdArgs, stdin, stdout, stderr, retryBase)
	}

	switch cmd {
	case "host", "search", "count", "dns", "resolve", "reverse", "scan", "alert", "info", "myip":
	default:
		return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}

	apiKey := getEnv("SHODAN_API_KEY")
	if apiKey == "" {
		return fmt.Errorf("SHODAN_API_KEY environment variable not set")
	}

	s := newClient(apiKey)

	switch cmd {
	case "host":
		return runHostWithIO(ctx, s, cmdArgs, stdin, stdout, stderr, retryBase)
	case "search":
		return runSearch(ctx, s, cmdArgs, stdout, pagePause, retryBase)
	case "count":
		return runCount(ctx, s, cmdArgs, stdout)
	case "dns":
		return runDNS(ctx, s, cmdArgs, stdout)
	case "resolve":
		return runResolveWithIO(ctx, s, cmdArgs, stdin, stdout)
	case "reverse":
		return runReverseWithIO(ctx, s, cmdArgs, stdin, stdout)
	case "scan":
		return runScanWithIO(ctx, s, cmdArgs, stdin, stdout)
	case "alert":
		return runAlertWithIO(ctx, s, cmdArgs, stdin, stdout)
	case "info":
		return runInfo(ctx, s, cmdArgs, stdout)
	case "myip":
		return runMyIP(ctx, s, cmdArgs, stdout)
	default:
		return fmt.Errorf("%s", usage)
	}
}

// main dispatches CLI commands with signal-aware cancellation.
func main() {
	os.Exit(mainExit())
}

// mainExit runs the CLI with signal handling and returns the process exit code.
func mainExit() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if info, ok := debug.ReadBuildInfo(); ok {
		version, commit, date = resolveBuildInfo(version, commit, date, info)
	}

	clientFactory := func(apiKey string) *shodan.Client {
		return shodan.NewClient(apiKey, shodan.WithUserAgent("shodan-go/"+version))
	}

	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr, clientFactory, pagePauseDelay, retryBaseDelay); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}
