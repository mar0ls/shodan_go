package main

import (
	"context"
	"fmt"
	"io"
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
		printLine(w, "%-18s %-24s size=%-6d ips=%s", a.ID, a.Name, a.Size, strings.Join(a.Filters.IP, ","))
	}
	return nil
}

// runAlertInfo prints one network alert by ID.
func runAlertInfo(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	opts, positional, err := parseFormatOutArgs(args)
	if err != nil {
		return err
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
		name      string
		expires   int
		inputPath string
		outPath   string
		format    = formatText
	)
	positional, err := parseFlags(args, flagSet{
		"name": valueFlag(func(v string) error {
			name = strings.TrimSpace(v)
			return nil
		}),
		"expires": intFlag(&expires, "expires", 0),
		"input":   inputFlag(&inputPath),
		"format":  formatFlag(&format, formatText, formatJSON),
		"out":     stringFlag(&outPath),
	})
	if err != nil {
		return err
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
	printLine(w, "Deleted alert: %s", id)
	return nil
}

// formatAlertText prints alert details in text form.
func formatAlertText(w io.Writer, alert *shodan.Alert) {
	printLine(w, "ID:      %s", alert.ID)
	printLine(w, "Name:    %s", alert.Name)
	printLine(w, "Size:    %d", alert.Size)
	if alert.Created != "" {
		printLine(w, "Created: %s", alert.Created)
	}
	if len(alert.Filters.IP) > 0 {
		printLine(w, "IPs:     %s", strings.Join(alert.Filters.IP, ", "))
	}
}
