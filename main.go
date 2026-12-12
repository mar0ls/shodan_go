// Command main is a CLI for querying Shodan host, search, DNS, and account endpoints.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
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
  %s host [options] <ip>               - details for a specific host
  %s host [options] --input <file|->   - details for hosts from file/stdin
  %s search [options] <query>          - host search (100 results/page)
  %s count [options] <query>           - count results without using credits
  %s dns [options] <domain>            - DNS records and subdomains
  %s resolve [options] <hostname> [...] - resolve hostnames to IPs
  %s reverse [options] <ip> [...]      - reverse DNS lookup for IPs
  %s info [options]                    - show API plan and remaining credits
  %s myip [options]                    - show your public IP
  %s version                           - show CLI version information

Common options (supported by most commands):
  --format F          output format (command-dependent: text, json, ndjson, tsv)
  --out <file>        save JSON output to a file (relative or absolute path)
  --input <file|->    read targets from file or stdin (host, resolve, reverse)
  --no-header         suppress metadata/header lines in text/tsv output

Host options:
  --history           include historical banners
  --minify            return only open ports and basic host info
  --continue-on-error keep processing remaining IPs on error in --input mode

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
  %s info
  %s host --format json 8.8.8.8
  %s search "webcam country:PL"
  %s search --page 3 --all --max-pages 5 "apache country:PL"
  %s search --format ndjson --no-header "nginx country:DE"
  %s count --facets country:10,port:5 "nginx"
  %s dns --all-records example.com
  %s resolve google.com cloudflare.com
  %s reverse 8.8.8.8 1.1.1.1
  %s myip`,
		bin, bin, bin, bin, bin, bin, bin, bin, bin, bin,
		bin, bin, bin, bin, bin, bin, bin, bin, bin, bin)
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
	if cmd == "version" || cmd == "-v" || cmd == "--version" {
		_, _ = fmt.Fprintln(stdout, formatVersion())
		return nil
	}

	switch cmd {
	case "host", "search", "count", "dns", "resolve", "reverse", "info", "myip":
	default:
		return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}

	apiKey := getEnv("SHODAN_API_KEY")
	if apiKey == "" {
		return fmt.Errorf("SHODAN_API_KEY environment variable not set")
	}

	s := newClient(apiKey)
	cmdArgs := args[1:]

	switch cmd {
	case "host":
		return runHostWithIO(ctx, s, cmdArgs, stdin, stdout, stderr)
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

func mainExit() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	clientFactory := func(apiKey string) *shodan.Client {
		return shodan.NewClient(apiKey, shodan.WithUserAgent("shodan-go/"+version))
	}

	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr, clientFactory, pagePauseDelay, retryBaseDelay); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}
