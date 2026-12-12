package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	shodan "github.com/mar0ls/shodan_go/api"
)

// runScanWithIO dispatches on-demand scan subcommands: submit, status, list.
func runScanWithIO(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("missing scan subcommand: submit, status, or list")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "submit":
		return runScanSubmit(ctx, s, rest, stdin, w)
	case "status":
		return runScanStatus(ctx, s, rest, w)
	case "list":
		return runScanList(ctx, s, rest, w)
	default:
		return fmt.Errorf("unknown scan subcommand %q (expected: submit, status, list)", sub)
	}
}

// runScanSubmit submits IPs or CIDR ranges for scanning (consumes scan credits).
func runScanSubmit(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w io.Writer) error {
	opts := batchLookupOptions{Format: formatText}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--input" || arg == "-input":
			val, err := nextFlagValue(args, &i, "--input")
			if err != nil {
				return err
			}
			if opts.Input != "" {
				return fmt.Errorf("--input specified multiple times")
			}
			opts.Input = strings.TrimSpace(val)
			if opts.Input == "" {
				return fmt.Errorf("--input value cannot be empty")
			}
		case strings.HasPrefix(arg, "--input=") || strings.HasPrefix(arg, "-input="):
			if opts.Input != "" {
				return fmt.Errorf("--input specified multiple times")
			}
			opts.Input = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(arg, "--input="), "-input="))
			if opts.Input == "" {
				return fmt.Errorf("--input value cannot be empty")
			}
		case arg == "--format" || arg == "-format":
			val, err := nextFlagValue(args, &i, "--format")
			if err != nil {
				return err
			}
			f, err := normalizeFormat(val, formatText, formatJSON)
			if err != nil {
				return err
			}
			opts.Format = f
		case strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "-format="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--format="), "-format=")
			f, err := normalizeFormat(raw, formatText, formatJSON)
			if err != nil {
				return err
			}
			opts.Format = f
		case arg == "--out" || arg == "-out":
			val, err := nextFlagValue(args, &i, "--out")
			if err != nil {
				return err
			}
			opts.Out = val
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			opts.Out = strings.TrimPrefix(strings.TrimPrefix(arg, "--out="), "-out=")
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && len(arg) > 1):
			return fmt.Errorf("unknown flag: %s", arg)
		default:
			opts.Positional = append(opts.Positional, arg)
		}
	}

	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	targets := append([]string(nil), opts.Positional...)
	if opts.Input != "" {
		inputTargets, err := readInputValues(opts.Input, stdin)
		if err != nil {
			return err
		}
		targets = append(targets, inputTargets...)
	}
	targets = dedupeValues(targets)
	if len(targets) == 0 {
		return fmt.Errorf("missing IP or CIDR target(s), e.g. scan submit 8.8.8.8")
	}

	res, err := s.RequestScan(ctx, targets...)
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, res)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	if opts.Format == formatJSON {
		return writeJSON(w, res)
	}
	printLine(w, "Scan ID:      %s", res.ID)
	printLine(w, "IPs Count:    %d", res.Count)
	printLine(w, "Credits Left: %d", res.CreditsLeft)
	return nil
}

// runScanStatus prints the status of one scan by ID.
func runScanStatus(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	opts := simpleFormatOptions{Format: formatText}
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--format" || arg == "-format":
			val, err := nextFlagValue(args, &i, "--format")
			if err != nil {
				return err
			}
			f, err := normalizeFormat(val, formatText, formatJSON)
			if err != nil {
				return err
			}
			opts.Format = f
		case strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "-format="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--format="), "-format=")
			f, err := normalizeFormat(raw, formatText, formatJSON)
			if err != nil {
				return err
			}
			opts.Format = f
		case arg == "--out" || arg == "-out":
			val, err := nextFlagValue(args, &i, "--out")
			if err != nil {
				return err
			}
			opts.Out = val
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			opts.Out = strings.TrimPrefix(strings.TrimPrefix(arg, "--out="), "-out=")
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && len(arg) > 1):
			return fmt.Errorf("unknown flag: %s", arg)
		default:
			positional = append(positional, arg)
		}
	}

	if len(positional) == 0 {
		return fmt.Errorf("missing scan ID, e.g. scan status <scan-id>")
	}
	if len(positional) > 1 {
		return fmt.Errorf("too many arguments for scan status; expected 1 scan ID")
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	st, err := s.GetScanStatus(ctx, positional[0])
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, st)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	if opts.Format == formatJSON {
		return writeJSON(w, st)
	}
	printLine(w, "Scan ID: %s", st.ID)
	printLine(w, "Status:  %s", st.Status)
	if st.Count > 0 {
		printLine(w, "Count:   %d", st.Count)
	}
	if st.Created != "" {
		printLine(w, "Created: %s", st.Created)
	}
	return nil
}

// runScanList prints previously submitted scans.
func runScanList(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	opts, err := parseSimpleFormatArgs("scan list", args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	list, err := s.ListScans(ctx)
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, list)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	if opts.Format == formatJSON {
		return writeJSON(w, list)
	}
	printLine(w, "Total scans: %d", list.Total)
	for _, m := range list.Matches {
		printLine(w, "  %-24s %-12s size=%-5d created=%s", m.ID, m.Status, m.Size, m.Created)
	}
	return nil
}
