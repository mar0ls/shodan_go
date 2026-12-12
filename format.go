package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

const (
	formatText   = "text"
	formatJSON   = "json"
	formatNDJSON = "ndjson"
	formatTSV    = "tsv"

	searchFormatText   = formatText
	searchFormatJSON   = formatJSON
	searchFormatNDJSON = formatNDJSON
	searchFormatTSV    = formatTSV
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
	return normalizeFormat(raw, formatText, formatJSON, formatNDJSON, formatTSV)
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
			if i+1 >= len(args) {
				return nil, "", fmt.Errorf("missing value for --input")
			}
			if inputPath != "" {
				return nil, "", fmt.Errorf("--input specified multiple times")
			}
			inputPath = strings.TrimSpace(args[i+1])
			if inputPath == "" {
				return nil, "", fmt.Errorf("--input value cannot be empty")
			}
			i++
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
