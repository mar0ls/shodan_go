package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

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
			f, err := normalizeFormat(val, formatText, formatJSON, formatNDJSON, formatTSV, formatCSV)
			if err != nil {
				return opts, err
			}
			opts.Format = f
		case strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "-format="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--format="), "-format=")
			f, err := normalizeFormat(raw, formatText, formatJSON, formatNDJSON, formatTSV, formatCSV)
			if err != nil {
				return opts, err
			}
			opts.Format = f
		case arg == "--fields" || arg == "-fields":
			val, err := nextFlagValue(args, &i, "--fields")
			if err != nil {
				return opts, err
			}
			fields, err := parseFieldsFlag(val, hostAllowedFields)
			if err != nil {
				return opts, err
			}
			opts.Fields = fields
		case strings.HasPrefix(arg, "--fields=") || strings.HasPrefix(arg, "-fields="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--fields="), "-fields=")
			fields, err := parseFieldsFlag(raw, hostAllowedFields)
			if err != nil {
				return opts, err
			}
			opts.Fields = fields
		case arg == "--no-header" || arg == "-no-header":
			opts.NoHeader = true
		case arg == "--concurrency" || arg == "-concurrency":
			val, err := nextFlagValue(args, &i, "--concurrency")
			if err != nil {
				return opts, err
			}
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 {
				return opts, fmt.Errorf("--concurrency must be a number >= 1")
			}
			opts.Concurrency = n
		case strings.HasPrefix(arg, "--concurrency=") || strings.HasPrefix(arg, "-concurrency="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--concurrency="), "-concurrency=")
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				return opts, fmt.Errorf("--concurrency must be a number >= 1")
			}
			opts.Concurrency = n
		case arg == "--out" || arg == "-out":
			val, err := nextFlagValue(args, &i, "--out")
			if err != nil {
				return opts, err
			}
			opts.Out = val
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			opts.Out = strings.TrimPrefix(strings.TrimPrefix(arg, "--out="), "-out=")
		case arg == "--history" || arg == "-history":
			opts.History = true
		case arg == "--minify" || arg == "-minify":
			opts.Minify = true
		case arg == "--continue-on-error" || arg == "-continue-on-error":
			opts.ContinueOnError = true
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && len(arg) > 1):
			return opts, fmt.Errorf("unknown flag: %s", arg)
		default:
			opts.IPs = append(opts.IPs, arg)
		}
	}
	return opts, nil
}

// runHost fetches and prints details for one IP or many via --input.
func runHost(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runHostWithIO(ctx, s, args, os.Stdin, w, os.Stderr)
}

func runHostWithIO(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w, errW io.Writer) error {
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
		return s.GetHostByIPWithOptions(callCtx, ip, apiOpts)
	})

	hosts := make([]*shodan.Host, 0, len(ips))
	var lastErr error
	for i := range ips {
		if errs[i] != nil {
			if continueOnErr {
				lastErr = errs[i]
				_, _ = fmt.Fprintf(errW, "warning: %v\n", errs[i])
				continue
			}
			return errs[i]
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

func formatHostText(w io.Writer, host *shodan.Host) {
	_, _ = fmt.Fprintf(w, "IP:      %s\n", host.IPString)
	_, _ = fmt.Fprintf(w, "Org:     %s\n", host.Org)
	_, _ = fmt.Fprintf(w, "ISP:     %s\n", host.ISP)
	country := host.Location.CountryName
	if country == "" {
		country = host.Location.CountryCode
	}
	if country != "" {
		_, _ = fmt.Fprintf(w, "Country: %s\n", country)
	}
	if host.OS != nil && *host.OS != "" {
		_, _ = fmt.Fprintf(w, "OS:      %s\n", *host.OS)
	}
	if len(host.Hostnames) > 0 {
		_, _ = fmt.Fprintf(w, "Hosts:   %s\n", strings.Join(host.Hostnames, ", "))
	}
	if len(host.Tags) > 0 {
		_, _ = fmt.Fprintf(w, "Tags:    %s\n", strings.Join(host.Tags, ", "))
	}
	if len(host.Vulns) > 0 {
		_, _ = fmt.Fprintf(w, "Vulns:   %s\n", strings.Join(host.Vulns, ", "))
	}
	_, _ = fmt.Fprintf(w, "Ports:   %v\n", host.Ports)
}
