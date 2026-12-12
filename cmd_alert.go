package main

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	shodan "github.com/mar0ls/shodan_go/api"
)

// runAlertWithIO dispatches network alert subcommands: list, info, create, delete.
func runAlertWithIO(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("missing alert subcommand: list, info, create, or delete")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list":
		return runAlertList(ctx, s, rest, w)
	case "info":
		return runAlertInfo(ctx, s, rest, w)
	case "create":
		return runAlertCreate(ctx, s, rest, stdin, w)
	case "delete":
		return runAlertDelete(ctx, s, rest, w)
	default:
		return fmt.Errorf("unknown alert subcommand %q (expected: list, info, create, delete)", sub)
	}
}

// runAlertList prints all network alerts on the account.
func runAlertList(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	opts, err := parseSimpleFormatArgs("alert list", args)
	if err != nil {
		return err
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	alerts, err := s.ListAlerts(ctx)
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, alerts)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	if opts.Format == formatJSON {
		return writeJSON(w, alerts)
	}
	if len(alerts) == 0 {
		_, _ = fmt.Fprintln(w, "No network alerts found.")
		return nil
	}
	for _, a := range alerts {
		_, _ = fmt.Fprintf(w, "%-18s %-24s size=%-6d ips=%s\n", a.ID, a.Name, a.Size, strings.Join(a.Filters.IP, ","))
	}
	return nil
}

// runAlertInfo prints one network alert by ID.
func runAlertInfo(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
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
		return fmt.Errorf("missing alert ID, e.g. alert info <id>")
	}
	if len(positional) > 1 {
		return fmt.Errorf("too many arguments for alert info; expected 1 alert ID")
	}
	if opts.Out != "" {
		if err := validateOutPath(opts.Out); err != nil {
			return err
		}
	}

	alert, err := s.GetAlert(ctx, positional[0])
	if err != nil {
		return err
	}

	if opts.Out != "" {
		outputPath, writeErr := writeJSONFile(opts.Out, alert)
		if writeErr != nil {
			return writeErr
		}
		if opts.Format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	if opts.Format == formatJSON {
		return writeJSON(w, alert)
	}
	formatAlertText(w, alert)
	return nil
}

// runAlertCreate creates a network alert for IPs or CIDR ranges from args and/or --input.
func runAlertCreate(ctx context.Context, s *shodan.Client, args []string, stdin io.Reader, w io.Writer) error {
	var (
		name       string
		expires    int
		inputPath  string
		outPath    string
		format     = formatText
		positional []string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--name" || arg == "-name":
			val, err := nextFlagValue(args, &i, "--name")
			if err != nil {
				return err
			}
			name = strings.TrimSpace(val)
		case strings.HasPrefix(arg, "--name=") || strings.HasPrefix(arg, "-name="):
			name = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(arg, "--name="), "-name="))
		case arg == "--expires" || arg == "-expires":
			val, err := nextFlagValue(args, &i, "--expires")
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return fmt.Errorf("--expires must be a number >= 0")
			}
			expires = n
		case strings.HasPrefix(arg, "--expires=") || strings.HasPrefix(arg, "-expires="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--expires="), "-expires=")
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				return fmt.Errorf("--expires must be a number >= 0")
			}
			expires = n
		case arg == "--input" || arg == "-input":
			val, err := nextFlagValue(args, &i, "--input")
			if err != nil {
				return err
			}
			if inputPath != "" {
				return fmt.Errorf("--input specified multiple times")
			}
			inputPath = strings.TrimSpace(val)
			if inputPath == "" {
				return fmt.Errorf("--input value cannot be empty")
			}
		case strings.HasPrefix(arg, "--input=") || strings.HasPrefix(arg, "-input="):
			if inputPath != "" {
				return fmt.Errorf("--input specified multiple times")
			}
			inputPath = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(arg, "--input="), "-input="))
			if inputPath == "" {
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
			format = f
		case strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "-format="):
			raw := strings.TrimPrefix(strings.TrimPrefix(arg, "--format="), "-format=")
			f, err := normalizeFormat(raw, formatText, formatJSON)
			if err != nil {
				return err
			}
			format = f
		case arg == "--out" || arg == "-out":
			val, err := nextFlagValue(args, &i, "--out")
			if err != nil {
				return err
			}
			outPath = val
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			outPath = strings.TrimPrefix(strings.TrimPrefix(arg, "--out="), "-out=")
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && len(arg) > 1):
			return fmt.Errorf("unknown flag: %s", arg)
		default:
			positional = append(positional, arg)
		}
	}

	if name == "" {
		return fmt.Errorf("missing --name, e.g. alert create --name \"Prod\" 198.20.69.0/24")
	}
	if outPath != "" {
		if err := validateOutPath(outPath); err != nil {
			return err
		}
	}

	ips := append([]string(nil), positional...)
	if inputPath != "" {
		inputIPs, err := readInputValues(inputPath, stdin)
		if err != nil {
			return err
		}
		ips = append(ips, inputIPs...)
	}
	ips = dedupeValues(ips)
	if len(ips) == 0 {
		return fmt.Errorf("missing IP or CIDR target(s), e.g. alert create --name \"Prod\" 198.20.69.0/24")
	}

	alert, err := s.CreateAlert(ctx, name, ips, expires)
	if err != nil {
		return err
	}

	if outPath != "" {
		outputPath, writeErr := writeJSONFile(outPath, alert)
		if writeErr != nil {
			return writeErr
		}
		if format == formatText {
			_, _ = fmt.Fprintf(w, "Saved JSON to: %s\n\n", outputPath)
		}
	}

	if format == formatJSON {
		return writeJSON(w, alert)
	}
	formatAlertText(w, alert)
	return nil
}

// runAlertDelete removes one network alert by ID.
func runAlertDelete(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("missing alert ID, e.g. alert delete <id>")
	}
	if len(args) > 1 {
		return fmt.Errorf("too many arguments for alert delete; expected 1 alert ID")
	}
	if strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("unknown flag: %s", args[0])
	}
	id := args[0]
	if err := s.DeleteAlert(ctx, id); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(w, "Deleted alert: %s\n", id)
	return nil
}

// formatAlertText prints alert details in text form.
func formatAlertText(w io.Writer, alert *shodan.Alert) {
	_, _ = fmt.Fprintf(w, "ID:      %s\n", alert.ID)
	_, _ = fmt.Fprintf(w, "Name:    %s\n", alert.Name)
	_, _ = fmt.Fprintf(w, "Size:    %d\n", alert.Size)
	if alert.Created != "" {
		_, _ = fmt.Fprintf(w, "Created: %s\n", alert.Created)
	}
	if len(alert.Filters.IP) > 0 {
		_, _ = fmt.Fprintf(w, "IPs:     %s\n", strings.Join(alert.Filters.IP, ", "))
	}
}
