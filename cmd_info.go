package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	shodan "github.com/mar0ls/shodan_go/api"
)

// simpleFormatOptions stores flags for commands that only take --format and --out.
type simpleFormatOptions struct {
	Format string
	Out    string
}

// parseSimpleFormatArgs parses --format and --out, rejecting positional arguments.
func parseSimpleFormatArgs(cmdName string, args []string) (simpleFormatOptions, error) {
	opts := simpleFormatOptions{Format: formatText}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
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
			return opts, fmt.Errorf("unexpected argument for %s: %s", cmdName, arg)
		}
	}
	return opts, nil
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
		_, _ = fmt.Fprintf(w, "Plan:          %s\n", info.Plan)
		_, _ = fmt.Fprintf(w, "Query Credits: %d\n", info.QueryCredits)
		_, _ = fmt.Fprintf(w, "Scan Credits:  %d\n", info.ScanCredits)
		_, _ = fmt.Fprintf(w, "Unlocked:      %t\n", info.Unlocked)
		_, _ = fmt.Fprintf(w, "HTTPS:         %t\n", info.HTTPS)
		_, _ = fmt.Fprintf(w, "Telnet:        %t\n", info.Telnet)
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
		_, _ = fmt.Fprintln(w, ip)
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
