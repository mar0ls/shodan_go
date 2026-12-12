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
	queryParts, err := parseFlags(args, flagSet{
		"facets": facetsFlag(&opts.Facets),
		"format": formatFlag(&opts.Format, formatText, formatJSON),
		"out":    stringFlag(&opts.Out),
	})
	if err != nil {
		return opts, err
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
		printLine(w, "Total results: %d", result.Total)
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
