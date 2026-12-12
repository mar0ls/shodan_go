package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	shodan "github.com/mar0ls/shodan_go/api"
)

// countOptions stores parsed flags and query text for the count command.
type countOptions struct {
	Facets []string
	Format string
	Out    string
	Query  string
}

// parseCountArgs parses flags and query tokens for the count command.
func parseCountArgs(args []string) (countOptions, error) {
	opts := countOptions{Format: formatText}
	queryParts := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--facets" || arg == "-facets":
			val, err := nextFlagValue(args, &i, "--facets")
			if err != nil {
				return opts, err
			}
			parsed := splitFacetsFlag(val)
			if len(parsed) == 0 {
				return opts, fmt.Errorf("--facets value cannot be empty")
			}
			opts.Facets = append(opts.Facets, parsed...)
		case strings.HasPrefix(arg, "--facets=") || strings.HasPrefix(arg, "-facets="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--facets="), "-facets=")
			parsed := splitFacetsFlag(raw)
			if len(parsed) == 0 {
				return opts, fmt.Errorf("--facets value cannot be empty")
			}
			opts.Facets = append(opts.Facets, parsed...)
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
			queryParts = append(queryParts, arg)
		}
	}

	opts.Query = strings.TrimSpace(strings.Join(queryParts, " "))
	if opts.Query == "" {
		return opts, fmt.Errorf("missing query, e.g. count \"apache country:PL\"")
	}
	return opts, nil
}

// runCount prints the number of results (and optional facet aggregations) for a query
// without consuming query credits.
func runCount(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	opts, err := parseCountArgs(args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	result, err := s.CountHosts(ctx, opts.Query, opts.Facets...)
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
		_, _ = fmt.Fprintf(w, "Total results: %d\n", result.Total)
		formatFacetsText(w, result.Facets)
	case formatJSON:
		if err := writeJSON(w, result); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
	return nil
}
