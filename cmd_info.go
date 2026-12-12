package main

import (
	"context"
	"fmt"
	"io"

	shodan "github.com/mar0ls/shodan_go/api"
)

// simpleFormatOptions stores flags for commands that only take --format and --out.
type simpleFormatOptions struct {
	Format string
	Out    string
}

// parseFormatOutArgs parses --format and --out and returns the positional arguments.
func parseFormatOutArgs(args []string) (simpleFormatOptions, []string, error) {
	opts := simpleFormatOptions{Format: formatText}
	positional, err := parseFlags(args, flagSet{
		"format": formatFlag(&opts.Format, formatText, formatJSON),
		"out":    stringFlag(&opts.Out),
	})
	return opts, positional, err
}

// parseSimpleFormatArgs parses --format and --out, rejecting positional arguments.
func parseSimpleFormatArgs(cmdName string, args []string) (simpleFormatOptions, error) {
	opts, positional, err := parseFormatOutArgs(args)
	if err == nil && len(positional) > 0 {
		err = fmt.Errorf("unexpected argument for %s: %s", cmdName, positional[0])
	}
	return opts, err
}

// runInfo displays Shodan API account plan, credits, and capabilities.
func runInfo(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	opts, err := parseSimpleFormatArgs("info", args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	info, err := s.GetAPIInfo(ctx)
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, info)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	switch opts.Format {
	case formatText:
		printLine(w, "Plan:          %s", info.Plan)
		printLine(w, "Query Credits: %d", info.QueryCredits)
		printLine(w, "Scan Credits:  %d", info.ScanCredits)
		printLine(w, "Unlocked:      %t", info.Unlocked)
		printLine(w, "HTTPS:         %t", info.HTTPS)
		printLine(w, "Telnet:        %t", info.Telnet)
	case formatJSON:
		return writeJSON(w, info)
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
	return nil
}

// runMyIP prints the caller's public IP address.
func runMyIP(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	opts, err := parseSimpleFormatArgs("myip", args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	ip, err := s.MyIP(ctx)
	if err != nil {
		return err
	}

	payload := struct {
		IP string `json:"ip"`
	}{IP: ip}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, payload)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	switch opts.Format {
	case formatText:
		printLine(w, "%s", ip)
	case formatJSON:
		return writeJSON(w, payload)
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
	return nil
}

// formatVersion formats build version metadata injected via -ldflags.
func formatVersion() string {
	return fmt.Sprintf("shodan-go %s (commit: %s, built: %s)", version, commit, date)
}
