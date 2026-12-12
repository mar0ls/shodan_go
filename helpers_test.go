package main

import (
	"context"
	"io"
	"os"

	shodan "github.com/mar0ls/shodan_go/api"
)

// Shortcuts that run a command against the process streams.

// runAlert dispatches network alert subcommands: list, info, create, delete.
func runAlert(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runAlertWithIO(ctx, s, args, os.Stdin, w)
}

// runResolve resolves hostnames to IP addresses from args and/or --input.
func runResolve(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runResolveWithIO(ctx, s, args, os.Stdin, w)
}

// runReverse performs reverse DNS lookup for IPs from args and/or --input.
func runReverse(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runReverseWithIO(ctx, s, args, os.Stdin, w)
}

// runHost fetches and prints details for one IP or many via --input.
func runHost(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runHostWithIO(ctx, s, args, os.Stdin, w, os.Stderr, 0)
}

// runInternetDB queries Shodan InternetDB for one or more IPs without requiring an API key.
func runInternetDB(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runInternetDBWithIO(ctx, s, args, os.Stdin, w, os.Stderr, 0)
}

// runScan dispatches on-demand scan subcommands: submit, status, list.
func runScan(ctx context.Context, s *shodan.Client, args []string, w io.Writer) error {
	return runScanWithIO(ctx, s, args, os.Stdin, w)
}
