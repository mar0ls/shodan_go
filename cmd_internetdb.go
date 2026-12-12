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

const defaultInternetDBConcurrency = 4

// internetDBOptions stores parsed flags and targets for the internetdb command.
type internetDBOptions struct {
	Input           string
	Format          string
	Fields          []string
	NoHeader        bool
	Out             string
	ContinueOnError bool
	Concurrency     int
	IPs             []string
}

// parseInternetDBArgs parses flags and target IP(s) for the internetdb command.
func parseInternetDBArgs(args []string) (internetDBOptions, error) {
	opts := internetDBOptions{Format: formatText, Concurrency: defaultInternetDBConcurrency}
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
			fields, err := parseFieldsFlag(val, internetDBAllowedFields)
			if err != nil {
				return opts, err
			}
			opts.Fields = fields
		case strings.HasPrefix(arg, "--fields=") || strings.HasPrefix(arg, "-fields="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--fields="), "-fields=")
			fields, err := parseFieldsFlag(raw, internetDBAllowedFields)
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

// runInternetDB queries Shodan InternetDB for one or more IPs without requiring an API key.
func runInternetDB(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runInternetDBWithIO(ctx, s, args, os.Stdin, w, os.Stderr)
}

func runInternetDBWithIO(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w, errW io.Writer) error {
	opts, err := parseInternetDBArgs(args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	ips := append([]string(nil), opts.IPs...)
	if opts.Input != "" {
		inputIPs, readErr := readInputValues(opts.Input, stdin)
		if readErr != nil {
			return readErr
		}
		ips = append(ips, inputIPs...)
	}
	ips = dedupeValues(ips)
	if len(ips) == 0 {
		return fmt.Errorf("missing IP address(es), e.g. internetdb 1.1.1.1")
	}

	batchMode := opts.Input != "" || len(ips) > 1
	continueOnErr := opts.ContinueOnError && batchMode
	results, errs := runConcurrent(ctx, ips, opts.Concurrency, continueOnErr, func(callCtx context.Context, ip string) (*shodan.InternetDBHost, error) {
		return s.GetInternetDB(callCtx, ip)
	})

	hosts := make([]*shodan.InternetDBHost, 0, len(ips))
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
			formatInternetDBText(w, host)
			if i < len(hosts)-1 {
				_, _ = fmt.Fprintln(w)
			}
		}
	case formatJSON:
		return writeJSON(w, jsonPayload)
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
			fields = defaultInternetDBFields
		}
		rows := make([][]string, len(hosts))
		for i, host := range hosts {
			row := make([]string, len(fields))
			for j, f := range fields {
				row[j] = internetDBFieldValue(*host, f)
			}
			rows[i] = row
		}
		return writeTabular(w, opts.Format, opts.NoHeader, fields, rows)
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
	return nil
}

func formatInternetDBText(w io.Writer, host *shodan.InternetDBHost) {
	_, _ = fmt.Fprintf(w, "IP:        %s\n", host.IP)
	_, _ = fmt.Fprintf(w, "Ports:     %v\n", host.Ports)
	if len(host.Hostnames) > 0 {
		_, _ = fmt.Fprintf(w, "Hostnames: %s\n", strings.Join(host.Hostnames, ", "))
	}
	if len(host.Tags) > 0 {
		_, _ = fmt.Fprintf(w, "Tags:      %s\n", strings.Join(host.Tags, ", "))
	}
	if len(host.Vulns) > 0 {
		_, _ = fmt.Fprintf(w, "Vulns:     %s\n", strings.Join(host.Vulns, ", "))
	}
	if len(host.CPEs) > 0 {
		_, _ = fmt.Fprintf(w, "CPEs:      %s\n", strings.Join(host.CPEs, ", "))
	}
}
