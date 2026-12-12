package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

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
	ips, err := parseFlags(args, flagSet{
		"input":             inputFlag(&opts.Input),
		"format":            formatFlag(&opts.Format, formatText, formatJSON, formatNDJSON, formatTSV, formatCSV),
		"fields":            fieldsFlag(&opts.Fields, internetDBAllowedFields),
		"no-header":         switchFlag(&opts.NoHeader),
		"concurrency":       intFlag(&opts.Concurrency, "concurrency", 1),
		"out":               stringFlag(&opts.Out),
		"continue-on-error": switchFlag(&opts.ContinueOnError),
	})
	opts.IPs = ips
	return opts, err
}

// runInternetDBWithIO queries Shodan InternetDB for one or more IPs without an API key.
func runInternetDBWithIO(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w, errW io.Writer, retryBase time.Duration) error {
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
		host, err := withRetry(callCtx, ip, retryBase, func(c context.Context) (*shodan.InternetDBHost, error) {
			return s.GetInternetDB(c, ip)
		})
		var apiErr *shodan.APIError
		if batchMode && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return nil, nil // InternetDB has no record for this address.
		}
		return host, err
	})

	if !continueOnErr {
		if err := batchError(ctx, errs); err != nil {
			return err
		}
	}

	hosts := make([]*shodan.InternetDBHost, 0, len(ips))
	var lastErr error
	for i := range ips {
		if errs[i] != nil {
			lastErr = errs[i]
			printLine(errW, "warning: %v", errs[i])
			continue
		}
		if results[i] == nil {
			printLine(errW, "warning: no InternetDB data for %s", ips[i])
			continue
		}
		hosts = append(hosts, results[i])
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

// formatInternetDBText prints an InternetDB record in text form.
func formatInternetDBText(w io.Writer, host *shodan.InternetDBHost) {
	printLine(w, "IP:        %s", host.IP)
	printLine(w, "Ports:     %v", host.Ports)
	if len(host.Hostnames) > 0 {
		printLine(w, "Hostnames: %s", strings.Join(host.Hostnames, ", "))
	}
	if len(host.Tags) > 0 {
		printLine(w, "Tags:      %s", strings.Join(host.Tags, ", "))
	}
	if len(host.Vulns) > 0 {
		printLine(w, "Vulns:     %s", strings.Join(host.Vulns, ", "))
	}
	if len(host.CPEs) > 0 {
		printLine(w, "CPEs:      %s", strings.Join(host.CPEs, ", "))
	}
}
