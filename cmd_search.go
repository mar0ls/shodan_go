package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

const (
	maxRetries     = 3               // maximum number of retry attempts per page fetch
	retryBaseDelay = 2 * time.Second // base wait between retries; multiplied by attempt number
	resultsPerPage = 100             // Shodan returns at most 100 results per page
	pagePauseDelay = 1 * time.Second // delay between pages in --all mode to avoid rate limiting
)

// searchOptions stores parsed flags and query text for the search command.
type searchOptions struct {
	Page          int
	All           bool
	MaxPages      int
	Out           string
	Format        string
	Fields        []string
	Facets        []string
	NoHeader      bool
	FailOnEmpty   bool
	FailOnPartial bool
	Query         string
}

// searchOutput is the JSON snapshot written to --out and --format json.
type searchOutput struct {
	Query         string                         `json:"query"`
	Total         int                            `json:"total"`
	TotalPages    int                            `json:"total_pages"`
	FetchedPages  int                            `json:"fetched_pages"`
	Page          int                            `json:"page"`
	AllPages      bool                           `json:"all_pages"`
	Partial       bool                           `json:"partial"`
	PartialReason string                         `json:"partial_reason,omitempty"`
	Count         int                            `json:"count"`
	Facets        map[string][]shodan.FacetCount `json:"facets,omitempty"`
	Matches       []shodan.Host                  `json:"matches"`
}

// parseSearchArgs accepts flags in any order, then treats remaining tokens as query text.
func parseSearchArgs(args []string) (searchOptions, error) {
	opts := searchOptions{Page: 1, Format: formatText}
	queryParts, err := parseFlags(args, flagSet{
		"all":             switchFlag(&opts.All),
		"fail-on-partial": switchFlag(&opts.FailOnPartial),
		"fail-on-empty":   switchFlag(&opts.FailOnEmpty),
		"no-header":       switchFlag(&opts.NoHeader),
		"page":            intFlag(&opts.Page, "page", 1),
		"max-pages":       intFlag(&opts.MaxPages, "max-pages", 1),
		"format":          formatFlag(&opts.Format, formatText, formatJSON, formatNDJSON, formatTSV, formatCSV),
		"fields":          fieldsFlag(&opts.Fields, hostAllowedFields),
		"facets":          facetsFlag(&opts.Facets),
		"out":             stringFlag(&opts.Out),
	})
	if err != nil {
		return opts, err
	}

	opts.Query = strings.TrimSpace(strings.Join(queryParts, " "))
	if opts.Query == "" {
		return opts, fmt.Errorf("missing query, e.g. %s search \"apache country:PL\"", filepath.Base(os.Args[0]))
	}

	return opts, nil
}

// fetchPageWithRetry fetches a single search page, retrying transient failures up to maxRetries times.
// Non-retryable API errors (4xx except 429) and canceled contexts fail immediately.
// baseDelay is multiplied by the attempt number between retries; pass 0 to skip sleeping (tests).
func fetchPageWithRetry(ctx context.Context, s *shodan.Client, query string, page int, baseDelay time.Duration) (*shodan.SearchResult, error) {
	var (
		r   *shodan.SearchResult
		err error
	)
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("page %d: %w", page, ctxErr)
		}
		r, err = s.SearchHosts(ctx, query, page)
		if err == nil {
			return r, nil
		}
		if !shodan.IsRetryableError(err) || ctx.Err() != nil {
			return nil, fmt.Errorf("page %d: %w", page, err)
		}
		log.Printf("page %d attempt %d failed: %v", page, attempt, err)
		if attempt < maxRetries && baseDelay > 0 {
			wait := time.Duration(attempt) * baseDelay
			var apiErr *shodan.APIError
			if errors.As(err, &apiErr) && apiErr.RetryAfter > wait {
				wait = apiErr.RetryAfter
			}
			log.Printf("retrying in %v...", wait)
			if sleepErr := sleepContext(ctx, wait); sleepErr != nil {
				return nil, fmt.Errorf("page %d: %w", page, sleepErr)
			}
		}
	}
	return nil, fmt.Errorf("page %d: all %d attempts failed: %w", page, maxRetries, err)
}

// runSearch executes a paginated host search and optionally exports JSON.
// pagePause is the delay between page fetches in --all mode (pass 0 in tests).
// retryBase is the base delay for fetchPageWithRetry (pass 0 in tests).
func runSearch(ctx context.Context, s *shodan.Client, args []string, w io.Writer, pagePause, retryBase time.Duration) error {
	opts, err := parseSearchArgs(args)
	if err != nil {
		return err
	}
	if opts.MaxPages > 0 && !opts.All {
		return fmt.Errorf("--max-pages requires --all")
	}
	if opts.FailOnPartial && !opts.All {
		return fmt.Errorf("--fail-on-partial requires --all")
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}
	printHeaders := opts.Format == formatText && !opts.NoHeader

	startPage := opts.Page

	first, err := s.SearchHosts(ctx, opts.Query, startPage, opts.Facets...)
	if err != nil {
		return err
	}
	totalPages := int(math.Ceil(float64(first.Total) / float64(resultsPerPage)))
	if printHeaders {
		_, _ = fmt.Fprintf(w, "Found results: %d  |  Pages: %d\n\n", first.Total, totalPages)
	}

	matches := first.Matches
	fetchedPages := 1
	partial := false
	partialReason := ""

	if opts.All && totalPages > startPage {
		fetchUntil := totalPages
		if opts.MaxPages > 0 {
			cappedEnd := startPage + opts.MaxPages - 1
			if cappedEnd < fetchUntil {
				fetchUntil = cappedEnd
				partial = true
				partialReason = fmt.Sprintf("stopped after %d pages due to --max-pages", opts.MaxPages)
			}
		}

		plannedAdditional := max(fetchUntil-startPage, 0)
		if printHeaders {
			_, _ = fmt.Fprintf(w, "Fetching pages %d-%d of %d (will consume up to %d credits)...\n", startPage, fetchUntil, totalPages, plannedAdditional)
		}
		for p := startPage + 1; p <= fetchUntil; p++ {
			if printHeaders {
				_, _ = fmt.Fprintf(w, "  page %d/%d\n", p, fetchUntil)
			}
			if sleepErr := sleepContext(ctx, pagePause); sleepErr != nil {
				log.Printf("interrupted before page %d: %v", p, sleepErr)
				log.Printf("continuing with %d results collected so far (pages %d-%d)", len(matches), startPage, p-1)
				log.Printf("tip: re-run with --page %d --all to resume later", p)
				partial = true
				partialReason = fmt.Sprintf("interrupted at page %d", p)
				break
			}
			r, fetchErr := fetchPageWithRetry(ctx, s, opts.Query, p, retryBase)
			if fetchErr != nil {
				log.Printf("error while fetching page %d: %v", p, fetchErr)
				log.Printf("continuing with %d results collected so far (pages %d-%d)", len(matches), startPage, p-1)
				log.Printf("tip: re-run with --page %d --all to resume later", p)
				partial = true
				partialReason = fmt.Sprintf("stopped at page %d due to fetch error", p)
				break
			}
			fetchedPages++
			matches = append(matches, r.Matches...)
		}
		lastFetchedPage := startPage + fetchedPages - 1
		if lastFetchedPage < totalPages && partialReason == "" {
			partial = true
			partialReason = fmt.Sprintf("fetched %d out of %d pages", fetchedPages, totalPages)
		}
		if printHeaders {
			if partial {
				_, _ = fmt.Fprintf(w, "Partial results: %s\n", partialReason)
			}
			_, _ = fmt.Fprintln(w)
		}
	}

	if !opts.All && printHeaders {
		_, _ = fmt.Fprintf(w, "Selected page: %d\n\n", opts.Page)
	}

	if opts.FailOnEmpty && len(matches) == 0 {
		return fmt.Errorf("no results found (fail-on-empty enabled)")
	}

	payload := searchOutput{
		Query:         opts.Query,
		Total:         first.Total,
		TotalPages:    totalPages,
		FetchedPages:  fetchedPages,
		Page:          startPage,
		AllPages:      opts.All,
		Partial:       partial,
		PartialReason: partialReason,
		Count:         len(matches),
		Facets:        first.Facets,
		Matches:       matches,
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, payload)
		if writeErr != nil {
			return writeErr
		}
		if printHeaders {
			_, _ = fmt.Fprintf(w, "Saved full JSON (%d records) to: %s\n\n", len(matches), outputPath)
		}
	}

	switch opts.Format {
	case formatText:
		for _, host := range matches {
			_, _ = fmt.Fprintln(w, formatLine(host))
		}
		if !opts.NoHeader && len(first.Facets) > 0 {
			formatFacetsText(w, first.Facets)
		}
	case formatJSON:
		if err := writeJSON(w, payload); err != nil {
			return err
		}
	case formatNDJSON:
		encoder := json.NewEncoder(w)
		for _, host := range matches {
			if err := encoder.Encode(host); err != nil {
				return fmt.Errorf("encode ndjson: %w", err)
			}
		}
	case formatTSV, formatCSV:
		fields := opts.Fields
		if len(fields) == 0 {
			fields = defaultSearchFields
		}
		rows := make([][]string, len(matches))
		for i, host := range matches {
			row := make([]string, len(fields))
			for j, f := range fields {
				row[j] = hostFieldValue(host, f)
			}
			rows[i] = row
		}
		if err := writeTabular(w, opts.Format, opts.NoHeader, fields, rows); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
	if opts.FailOnPartial && partial {
		return fmt.Errorf("partial results (fail-on-partial enabled): %s", partialReason)
	}
	return nil
}
