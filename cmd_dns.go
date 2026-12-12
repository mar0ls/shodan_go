package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	shodan "github.com/mar0ls/shodan_go/api"
)

// dnsOptions stores parsed flags and target domain for the dns command.
type dnsOptions struct {
	AllRecords bool
	MaxPages   int
	Format     string
	Out        string
	Domain     string
}

// parseDNSArgs parses flags and domain argument for the dns command.
func parseDNSArgs(args []string) (dnsOptions, error) {
	opts := dnsOptions{Format: formatText}
	positional := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--all-records" || arg == "-all-records":
			opts.AllRecords = true
		case arg == "--max-pages" || arg == "-max-pages":
			val, err := nextFlagValue(args, &i, "--max-pages")
			if err != nil {
				return opts, err
			}
			v, err := strconv.Atoi(val)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("--max-pages must be a number >= 1")
			}
			opts.MaxPages = v
		case strings.HasPrefix(arg, "--max-pages=") || strings.HasPrefix(arg, "-max-pages="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--max-pages="), "-max-pages=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("--max-pages must be a number >= 1")
			}
			opts.MaxPages = v
		case arg == "--format" || arg == "-format":
			val, err := nextFlagValue(args, &i, "--format")
			if err != nil {
				return opts, err
			}
			f, err := normalizeFormat(val, formatText, formatJSON)
			if err != nil {
				return opts, err
			}
			opts.Format = f
		case strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "-format="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--format="), "-format=")
			f, err := normalizeFormat(raw, formatText, formatJSON)
			if err != nil {
				return opts, err
			}
			opts.Format = f
		case arg == "--out" || arg == "-out":
			val, err := nextFlagValue(args, &i, "--out")
			if err != nil {
				return opts, err
			}
			opts.Out = val
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			opts.Out = strings.TrimPrefix(strings.TrimPrefix(arg, "--out="), "-out=")
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && len(arg) > 1):
			return opts, fmt.Errorf("unknown flag: %s", arg)
		default:
			positional = append(positional, arg)
		}
	}

	if len(positional) == 0 {
		return opts, fmt.Errorf("missing domain, e.g. dns example.com")
	}
	if len(positional) > 1 {
		return opts, fmt.Errorf("too many arguments for dns; expected exactly 1 domain")
	}
	opts.Domain = positional[0]
	return opts, nil
}

// runDNS prints DNS records and subdomains for a domain.
// Accepts --all-records to fetch all API pages and print all records without the default cap.
func runDNS(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	opts, err := parseDNSArgs(args)
	if err != nil {
		return err
	}
	if opts.MaxPages > 0 && !opts.AllRecords {
		return fmt.Errorf("--max-pages requires --all-records")
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	var info *shodan.DomainInfo
	if opts.AllRecords {
		info, err = s.GetDomainAll(ctx, opts.Domain, opts.MaxPages)
	} else {
		info, err = s.GetDomain(ctx, opts.Domain)
	}
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, info)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	switch opts.Format {
	case formatJSON:
		return writeJSON(w, info)
	case formatText:
		const maxRecords = 50
		_, _ = fmt.Fprintf(w, "Domain:     %s\n", info.Domain)
		if len(info.Tags) > 0 {
			_, _ = fmt.Fprintf(w, "Tags:       %s\n", strings.Join(info.Tags, ", "))
		}
		if len(info.Subdomains) > 0 {
			_, _ = fmt.Fprintf(w, "Subdomains: %d found\n", len(info.Subdomains))
		}
		if len(info.Data) > 0 {
			shown := len(info.Data)
			truncated := false
			if !opts.AllRecords && shown > maxRecords {
				shown = maxRecords
				truncated = true
			}
			_, _ = fmt.Fprintf(w, "DNS Records (%d):\n", len(info.Data))
			for _, rec := range info.Data[:shown] {
				sub := rec.Subdomain
				if sub == "" {
					sub = "@"
				}
				fqdn := sub + "." + info.Domain
				if len(fqdn) > 50 {
					fqdn = fqdn[:47] + "..."
				}
				_, _ = fmt.Fprintf(w, "  %-52s %-6s %s\n", fqdn, rec.Type, rec.Value)
			}
			if truncated {
				_, _ = fmt.Fprintf(w, "  ... and %d more records (use --all-records to show all)\n", len(info.Data)-maxRecords)
			} else if info.More {
				_, _ = fmt.Fprintln(w, "  ... additional pages available on Shodan (use --all-records to fetch all pages)")
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
}

// batchLookupOptions stores shared options for resolve and reverse commands.
type batchLookupOptions struct {
	Input      string
	Format     string
	NoHeader   bool
	Out        string
	Positional []string
}

func parseBatchLookupArgs(args []string) (batchLookupOptions, error) {
	opts := batchLookupOptions{Format: formatText}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--input" || arg == "-input":
			val, err := nextFlagValue(args, &i, "--input")
			if err != nil {
				return opts, err
			}
			if opts.Input != "" {
				return opts, fmt.Errorf("--input specified multiple times")
			}
			opts.Input = strings.TrimSpace(val)
			if opts.Input == "" {
				return opts, fmt.Errorf("--input value cannot be empty")
			}
		case strings.HasPrefix(arg, "--input=") || strings.HasPrefix(arg, "-input="):
			if opts.Input != "" {
				return opts, fmt.Errorf("--input specified multiple times")
			}
			opts.Input = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(arg, "--input="), "-input="))
			if opts.Input == "" {
				return opts, fmt.Errorf("--input value cannot be empty")
			}
		case arg == "--format" || arg == "-format":
			val, err := nextFlagValue(args, &i, "--format")
			if err != nil {
				return opts, err
			}
			f, err := normalizeFormat(val, formatText, formatJSON, formatTSV)
			if err != nil {
				return opts, err
			}
			opts.Format = f
		case strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "-format="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--format="), "-format=")
			f, err := normalizeFormat(raw, formatText, formatJSON, formatTSV)
			if err != nil {
				return opts, err
			}
			opts.Format = f
		case arg == "--no-header" || arg == "-no-header":
			opts.NoHeader = true
		case arg == "--out" || arg == "-out":
			val, err := nextFlagValue(args, &i, "--out")
			if err != nil {
				return opts, err
			}
			opts.Out = val
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			opts.Out = strings.TrimPrefix(strings.TrimPrefix(arg, "--out="), "-out=")
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && len(arg) > 1):
			return opts, fmt.Errorf("unknown flag: %s", arg)
		default:
			opts.Positional = append(opts.Positional, arg)
		}
	}
	return opts, nil
}

// runResolve resolves hostnames to IP addresses from args and/or --input.
func runResolve(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runResolveWithIO(ctx, s, args, os.Stdin, w)
}

func runResolveWithIO(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w io.Writer) error {
	opts, err := parseBatchLookupArgs(args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}
	hosts := append([]string(nil), opts.Positional...)
	if opts.Input != "" {
		inputHosts, readErr := readInputValues(opts.Input, stdin)
		if readErr != nil {
			return readErr
		}
		hosts = append(hosts, inputHosts...)
	}
	hosts = dedupeValues(hosts)
	if len(hosts) == 0 {
		return fmt.Errorf("missing hostname(s), e.g. resolve google.com cloudflare.com")
	}

	result, err := s.ResolveHostnames(ctx, hosts...)
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, result)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	switch opts.Format {
	case formatText:
		for _, host := range hosts {
			ip, ok := result[host]
			if !ok || ip == "" {
				ip = "(not found)"
			}
			_, _ = fmt.Fprintf(w, "%-40s %s\n", host, ip)
		}
	case formatJSON:
		return writeJSON(w, result)
	case formatTSV:
		if !opts.NoHeader {
			_, _ = fmt.Fprintln(w, "hostname\tip")
		}
		for _, host := range hosts {
			_, _ = fmt.Fprintf(w, "%s\t%s\n", sanitizeTSVField(host), sanitizeTSVField(result[host]))
		}
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
	return nil
}

// runReverse performs reverse DNS lookup for IPs from args and/or --input.
func runReverse(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runReverseWithIO(ctx, s, args, os.Stdin, w)
}

func runReverseWithIO(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w io.Writer) error {
	opts, err := parseBatchLookupArgs(args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}
	ips := append([]string(nil), opts.Positional...)
	if opts.Input != "" {
		inputIPs, readErr := readInputValues(opts.Input, stdin)
		if readErr != nil {
			return readErr
		}
		ips = append(ips, inputIPs...)
	}
	ips = dedupeValues(ips)
	if len(ips) == 0 {
		return fmt.Errorf("missing IP address(es), e.g. reverse 8.8.8.8 1.1.1.1")
	}

	result, err := s.ReverseIPs(ctx, ips...)
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, result)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	switch opts.Format {
	case formatText:
		for _, ip := range ips {
			hosts, ok := result[ip]
			if !ok || len(hosts) == 0 {
				_, _ = fmt.Fprintf(w, "%-18s (no PTR record)\n", ip)
			} else {
				_, _ = fmt.Fprintf(w, "%-18s %s\n", ip, strings.Join(hosts, ", "))
			}
		}
	case formatJSON:
		return writeJSON(w, result)
	case formatTSV:
		if !opts.NoHeader {
			_, _ = fmt.Fprintln(w, "ip\thostnames")
		}
		for _, ip := range ips {
			_, _ = fmt.Fprintf(w, "%s\t%s\n", sanitizeTSVField(ip), sanitizeTSVField(strings.Join(result[ip], ",")))
		}
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
	return nil
}
