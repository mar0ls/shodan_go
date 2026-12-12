package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

// hostOptions stores parsed flags and targets for the host command.
type hostOptions struct {
	Input           string
	Format          string
	Fields          []string
	NoHeader        bool
	Out             string
	History         bool
	Minify          bool
	ContinueOnError bool
	Concurrency     int
	IPs             []string
}

// parseHostArgs parses flags and positional IP argument(s) for the host command.
func parseHostArgs(args []string) (hostOptions, error) {
	opts := hostOptions{Format: formatText, Concurrency: 1}
	ips, err := parseFlags(args, flagSet{
		"input":             inputFlag(&opts.Input),
		"format":            formatFlag(&opts.Format, formatText, formatJSON, formatNDJSON, formatTSV, formatCSV),
		"fields":            fieldsFlag(&opts.Fields, hostAllowedFields),
		"no-header":         switchFlag(&opts.NoHeader),
		"concurrency":       intFlag(&opts.Concurrency, "concurrency", 1),
		"out":               stringFlag(&opts.Out),
		"history":           switchFlag(&opts.History),
		"minify":            switchFlag(&opts.Minify),
		"continue-on-error": switchFlag(&opts.ContinueOnError),
	})
	opts.IPs = ips
	return opts, err
}

// runHostWithIO fetches and prints details for one IP or many via --input.
func runHostWithIO(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w, errW io.Writer, retryBase time.Duration) error {
	opts, err := parseHostArgs(args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	var ips []string
	batchMode := opts.Input != ""
	if !batchMode {
		if len(opts.IPs) == 0 {
			return fmt.Errorf("missing IP address, e.g. host 8.8.8.8")
		}
		if len(opts.IPs) > 1 {
			return fmt.Errorf("too many arguments for host; expected exactly 1 IP address")
		}
		ips = opts.IPs
	} else {
		if len(opts.IPs) > 0 {
			return fmt.Errorf("host: do not mix positional IPs with --input")
		}
		ips, err = readInputValues(opts.Input, stdin)
		if err != nil {
			return err
		}
		if len(ips) == 0 {
			return fmt.Errorf("no IP addresses found in --input source")
		}
	}

	apiOpts := shodan.HostOptions{
		History: opts.History,
		Minify:  opts.Minify,
	}

	continueOnErr := opts.ContinueOnError && batchMode
	results, errs := runConcurrent(ctx, ips, opts.Concurrency, continueOnErr, func(callCtx context.Context, ip string) (*shodan.Host, error) {
		return withRetry(callCtx, ip, retryBase, func(c context.Context) (*shodan.Host, error) {
			return s.GetHostByIPWithOptions(c, ip, apiOpts)
		})
	})

	if !continueOnErr {
		if err := batchError(ctx, errs); err != nil {
			return err
		}
	}

	hosts := make([]*shodan.Host, 0, len(ips))
	var lastErr error
	for i := range ips {
		if errs[i] != nil {
			lastErr = errs[i]
			printLine(errW, "warning: %v", errs[i])
			continue
		}
		if results[i] != nil {
			hosts = append(hosts, results[i])
		}
	}

	if len(hosts) == 0 && lastErr != nil {
		return lastErr
	}

	var jsonPayload any = hosts
	if !batchMode && len(hosts) == 1 {
		jsonPayload = hosts[0]
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, jsonPayload)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	switch opts.Format {
	case formatText:
		for i, host := range hosts {
			formatHostText(w, host)
			if i < len(hosts)-1 {
				_, _ = fmt.Fprintln(w)
			}
		}
	case formatJSON:
		if err := writeJSON(w, jsonPayload); err != nil {
			return err
		}
	case formatNDJSON:
		enc := json.NewEncoder(w)
		for _, host := range hosts {
			if err := enc.Encode(host); err != nil {
				return fmt.Errorf("encode ndjson: %w", err)
			}
		}
	case formatTSV, formatCSV:
		fields := opts.Fields
		if len(fields) == 0 {
			fields = defaultHostFields
		}
		rows := make([][]string, len(hosts))
		for i, host := range hosts {
			row := make([]string, len(fields))
			for j, f := range fields {
				row[j] = hostFieldValue(*host, f)
			}
			rows[i] = row
		}
		if err := writeTabular(w, opts.Format, opts.NoHeader, fields, rows); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
	return nil
}

// formatHostText prints host lookup details in text form.
func formatHostText(w io.Writer, host *shodan.Host) {
	printLine(w, "IP:      %s", host.IPString)
	printLine(w, "Org:     %s", host.Org)
	printLine(w, "ISP:     %s", host.ISP)
	country := host.Location.CountryName
	if country == "" {
		country = host.Location.CountryCode
	}
	if country != "" {
		printLine(w, "Country: %s", country)
	}
	if host.OS != nil && *host.OS != "" {
		printLine(w, "OS:      %s", *host.OS)
	}
	if len(host.Hostnames) > 0 {
		printLine(w, "Hosts:   %s", strings.Join(host.Hostnames, ", "))
	}
	if len(host.Tags) > 0 {
		printLine(w, "Tags:    %s", strings.Join(host.Tags, ", "))
	}
	if len(host.Vulns) > 0 {
		printLine(w, "Vulns:   %s", strings.Join(host.Vulns.IDs(), ", "))
	}
	printLine(w, "Ports:   %v", host.Ports)
}
