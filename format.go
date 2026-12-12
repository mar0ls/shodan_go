package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

const (
	formatText   = "text"
	formatJSON   = "json"
	formatNDJSON = "ndjson"
	formatTSV    = "tsv"
	formatCSV    = "csv"

	searchFormatText   = formatText
	searchFormatJSON   = formatJSON
	searchFormatNDJSON = formatNDJSON
	searchFormatTSV    = formatTSV
	searchFormatCSV    = formatCSV
)

var (
	defaultSearchFields = []string{"ip_str", "port", "org", "product", "version", "http_title"}
	defaultHostFields   = []string{"ip_str", "org", "isp", "country", "os", "ports", "hostnames", "tags", "vulns"}
	hostAllowedFields   = []string{
		"ip_str", "port", "ports", "transport", "org", "isp", "asn", "os",
		"product", "version", "http_title", "country", "country_code", "city",
		"hostnames", "domains", "tags", "vulns", "timestamp",
	}
	defaultInternetDBFields = []string{"ip", "ports", "hostnames", "tags", "vulns", "cpes"}
	internetDBAllowedFields = []string{"ip", "ports", "hostnames", "tags", "vulns", "cpes"}
)

// validateOutPath returns an error if the path contains ".." traversal components.
// Both absolute paths (e.g. /tmp/results.json) and relative paths are accepted;
// only upward traversal above the current directory is rejected.
func validateOutPath(path string) error {
	clean := filepath.Clean(path)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return fmt.Errorf("--out path must not traverse above the current directory")
	}
	return nil
}

// writeJSON encodes payload as indented JSON followed by a newline.
func writeJSON(w io.Writer, payload any) error {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal output: %w", err)
	}
	_, _ = fmt.Fprintln(w, string(data))
	return nil
}

// writeJSONFile validates path and writes payload as indented JSON with 0600 permissions.
func writeJSONFile(path string, payload any) (string, error) {
	if err := validateOutPath(path); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal output: %w", err)
	}
	outputPath := filepath.Clean(path)
	if err := os.WriteFile(outputPath, data, 0o600); err != nil {
		return "", fmt.Errorf("write output file: %w", err)
	}
	return outputPath, nil
}

// normalizeFormat validates raw against the allowed output format list.
func normalizeFormat(raw string, allowed ...string) (string, error) {
	format := strings.ToLower(strings.TrimSpace(raw))
	if slices.Contains(allowed, format) {
		return format, nil
	}
	return "", fmt.Errorf("--format must be one of: %s", strings.Join(allowed, ", "))
}

// normalizeSearchFormat validates and canonicalizes supported search output formats.
func normalizeSearchFormat(raw string) (string, error) {
	return normalizeFormat(raw, formatText, formatJSON, formatNDJSON, formatTSV, formatCSV)
}

// splitFacetsFlag splits a comma-separated facets argument into trimmed non-empty entries.
func splitFacetsFlag(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// parseFieldsFlag parses and validates a comma-separated --fields list against allowed names.
func parseFieldsFlag(raw string, allowed []string) ([]string, error) {
	parts := strings.Split(raw, ",")
	fields := make([]string, 0, len(parts))
	for _, p := range parts {
		f := strings.ToLower(strings.TrimSpace(p))
		if f == "" {
			continue
		}
		if !slices.Contains(allowed, f) {
			return nil, fmt.Errorf("unknown field %q (allowed: %s)", f, strings.Join(allowed, ", "))
		}
		fields = append(fields, f)
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("--fields value cannot be empty")
	}
	return fields, nil
}

// formatIntSlice joins integers with commas for tabular output.
func formatIntSlice(vals []int) string {
	if len(vals) == 0 {
		return ""
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

// hostFieldValue extracts a named field from a Shodan Host as a string.
func hostFieldValue(host shodan.Host, field string) string {
	switch field {
	case "ip_str":
		return host.IPString
	case "port":
		if host.Port == 0 {
			return ""
		}
		return strconv.Itoa(host.Port)
	case "ports":
		return formatIntSlice(host.Ports)
	case "transport":
		return host.Transport
	case "org":
		return host.Org
	case "isp":
		return host.ISP
	case "asn":
		return host.ASN
	case "os":
		if host.OS != nil {
			return *host.OS
		}
		return ""
	case "product":
		return host.Product
	case "version":
		return host.Version
	case "http_title":
		if host.HTTP != nil && host.HTTP.Title != nil {
			return *host.HTTP.Title
		}
		return ""
	case "country":
		if host.Location.CountryName != "" {
			return host.Location.CountryName
		}
		return host.Location.CountryCode
	case "country_code":
		return host.Location.CountryCode
	case "city":
		if host.Location.City != nil {
			return *host.Location.City
		}
		return ""
	case "hostnames":
		return strings.Join(host.Hostnames, ",")
	case "domains":
		return strings.Join(host.Domains, ",")
	case "tags":
		return strings.Join(host.Tags, ",")
	case "vulns":
		return strings.Join(host.Vulns, ",")
	case "timestamp":
		return host.Timestamp
	default:
		return ""
	}
}

// internetDBFieldValue extracts a named field from an InternetDBHost as a string.
func internetDBFieldValue(host shodan.InternetDBHost, field string) string {
	switch field {
	case "ip":
		return host.IP
	case "ports":
		return formatIntSlice(host.Ports)
	case "hostnames":
		return strings.Join(host.Hostnames, ",")
	case "tags":
		return strings.Join(host.Tags, ",")
	case "vulns":
		return strings.Join(host.Vulns, ",")
	case "cpes":
		return strings.Join(host.CPEs, ",")
	default:
		return ""
	}
}

// writeTabular renders headers and rows as either TSV or RFC 4180 CSV.
func writeTabular(w io.Writer, format string, noHeader bool, headers []string, rows [][]string) error {
	switch format {
	case formatTSV:
		if !noHeader {
			_, _ = fmt.Fprintln(w, strings.Join(headers, "\t"))
		}
		for _, row := range rows {
			clean := make([]string, len(row))
			for i, cell := range row {
				clean[i] = sanitizeTSVField(cell)
			}
			_, _ = fmt.Fprintln(w, strings.Join(clean, "\t"))
		}
		return nil
	case formatCSV:
		cw := csv.NewWriter(w)
		if !noHeader {
			if err := cw.Write(headers); err != nil {
				return fmt.Errorf("write csv header: %w", err)
			}
		}
		for _, row := range rows {
			if err := cw.Write(row); err != nil {
				return fmt.Errorf("write csv row: %w", err)
			}
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			return fmt.Errorf("flush csv: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported tabular format: %s", format)
	}
}

// formatFacetsText prints aggregated facet buckets in sorted facet-name order.
func formatFacetsText(w io.Writer, facets map[string][]shodan.FacetCount) {
	if len(facets) == 0 {
		return
	}
	keys := make([]string, 0, len(facets))
	for k := range facets {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		buckets := facets[k]
		if len(buckets) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(w, "\nFacet: %s\n", k)
		for _, b := range buckets {
			_, _ = fmt.Fprintf(w, "  %-30s %d\n", b.ValueString(), b.Count)
		}
	}
}

// nextFlagValue advances i and returns the argument value following a CLI flag.
func nextFlagValue(args []string, i *int, flagName string) (string, error) {
	next := *i + 1
	if next >= len(args) {
		return "", fmt.Errorf("missing value for %s", flagName)
	}
	*i = next
	return args[next], nil
}

// parseInputFlagArgs parses optional --input/-input while preserving positional args.
func parseInputFlagArgs(args []string) (positional []string, inputPath string, err error) {
	positional = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--input" || arg == "-input":
			val, err := nextFlagValue(args, &i, "--input")
			if err != nil {
				return nil, "", err
			}
			if inputPath != "" {
				return nil, "", fmt.Errorf("--input specified multiple times")
			}
			inputPath = strings.TrimSpace(val)
			if inputPath == "" {
				return nil, "", fmt.Errorf("--input value cannot be empty")
			}
		case strings.HasPrefix(arg, "--input=") || strings.HasPrefix(arg, "-input="):
			if inputPath != "" {
				return nil, "", fmt.Errorf("--input specified multiple times")
			}
			inputPath = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(arg, "--input="), "-input="))
			if inputPath == "" {
				return nil, "", fmt.Errorf("--input value cannot be empty")
			}
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && len(arg) > 1):
			return nil, "", fmt.Errorf("unknown flag: %s", arg)
		default:
			positional = append(positional, arg)
		}
	}
	return positional, inputPath, nil
}

// dedupeValues removes duplicate items while preserving first-seen order.
func dedupeValues(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// readInputValues reads newline-separated values from a file or stdin ("-").
// Empty lines and lines starting with "#" are ignored.
func readInputValues(path string, stdin io.Reader) ([]string, error) {
	var (
		r       io.Reader
		closeFn func() error
		source  string
	)
	if path == "-" {
		r = stdin
		source = "stdin"
	} else {
		cleanPath := filepath.Clean(path)
		f, err := os.Open(cleanPath)
		if err != nil {
			return nil, fmt.Errorf("open input file: %w", err)
		}
		r = f
		source = cleanPath
		closeFn = f.Close
	}
	if closeFn != nil {
		defer func() {
			_ = closeFn()
		}()
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	values := make([]string, 0)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		values = append(values, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", source, err)
	}
	return dedupeValues(values), nil
}

// sanitizeTSVField strips tabs and newlines so TSV columns stay well-formed.
func sanitizeTSVField(v string) string {
	trimmed := strings.TrimSpace(v)
	trimmed = strings.ReplaceAll(trimmed, "\t", " ")
	trimmed = strings.ReplaceAll(trimmed, "\n", " ")
	trimmed = strings.ReplaceAll(trimmed, "\r", " ")
	return trimmed
}

// formatLine builds one readable console row for search results.
func formatLine(host shodan.Host) string {
	extra := host.Org
	if host.Product != "" {
		extra += " | " + host.Product
		if host.Version != "" {
			extra += " " + host.Version
		}
	}
	if host.HTTP != nil && host.HTTP.Title != nil && *host.HTTP.Title != "" {
		extra += " | " + *host.HTTP.Title
	}
	return fmt.Sprintf("%-18s port %-6d %s", host.IPString, host.Port, extra)
}

// formatTSVLine renders one host row as tab-separated values for script-friendly output.
func formatTSVLine(host shodan.Host) string {
	title := ""
	if host.HTTP != nil && host.HTTP.Title != nil {
		title = *host.HTTP.Title
	}
	return fmt.Sprintf(
		"%s\t%d\t%s\t%s\t%s\t%s",
		sanitizeTSVField(host.IPString),
		host.Port,
		sanitizeTSVField(host.Org),
		sanitizeTSVField(host.Product),
		sanitizeTSVField(host.Version),
		sanitizeTSVField(title),
	)
}

// sleepContext waits for duration d or returns early if ctx is canceled.
func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// runConcurrent executes fn across items with up to concurrency workers, preserving input order.
// When continueOnError is false, the first error cancels remaining work.
func runConcurrent[T any, R any](
	ctx context.Context,
	items []T,
	concurrency int,
	continueOnError bool,
	fn func(context.Context, T) (R, error),
) ([]R, []error) {
	results := make([]R, len(items))
	errs := make([]error, len(items))
	if len(items) == 0 {
		return results, errs
	}

	if concurrency <= 1 || len(items) == 1 {
		for i, item := range items {
			res, err := fn(ctx, item)
			results[i] = res
			errs[i] = err
			if err != nil && !continueOnError {
				break
			}
		}
		return results, errs
	}

	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	workers := min(concurrency, len(items))
	jobs := make(chan int)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if workCtx.Err() != nil {
					errs[idx] = workCtx.Err()
					continue
				}
				res, err := fn(workCtx, items[idx])
				results[idx] = res
				errs[idx] = err
				if err != nil && !continueOnError {
					cancel()
				}
			}
		}()
	}

	for i := range items {
		if !continueOnError && workCtx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results, errs
}
