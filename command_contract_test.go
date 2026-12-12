package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	shodan "github.com/mar0ls/shodan_go/api"
)

// apiCommands lists one valid invocation of every command that reads from an API
// and supports --out. Flags are appended to it.
var apiCommands = [][]string{
	{"host", "1.2.3.4"},
	{"internetdb", "1.2.3.4"},
	{"search", "nginx"},
	{"count", "nginx"},
	{"dns", "example.com"},
	{"resolve", "example.com"},
	{"reverse", "1.2.3.4"},
	{"scan", "submit", "1.2.3.4"},
	{"scan", "status", "s1"},
	{"scan", "list"},
	{"alert", "list"},
	{"alert", "info", "a1"},
	{"alert", "create", "--name", "n", "192.0.2.0/24"},
	{"info"},
	{"myip"},
}

// fakeShodan answers every endpoint with a small valid response.
func fakeShodan(w http.ResponseWriter, r *http.Request) {
	bodies := map[string]string{
		"/shodan/host/search":     `{"total":1,"matches":[{"ip_str":"1.2.3.4","port":80}]}`,
		"/shodan/host/count":      `{"total":1,"facets":{"org":[{"value":"Acme","count":1}]}}`,
		"/shodan/host/1.2.3.4":    `{"ip_str":"1.2.3.4","ports":[80]}`,
		"/1.2.3.4":                `{"ip":"1.2.3.4","ports":[80]}`,
		"/dns/domain/example.com": `{"domain":"example.com","data":[{"type":"A","value":"1.2.3.4"}]}`,
		"/dns/resolve":            `{"example.com":"1.2.3.4"}`,
		"/dns/reverse":            `{"1.2.3.4":["example.com"]}`,
		"/shodan/scan":            `{"id":"s1","count":1,"credits_left":9}`,
		"/shodan/scan/s1":         `{"id":"s1","status":"DONE","count":1,"created":"2026-01-01"}`,
		"/shodan/scans":           `{"total":1,"matches":[{"id":"s1","status":"DONE"}]}`,
		"/shodan/alert/info":      `[{"id":"a1","name":"n","filters":{"ip":["192.0.2.0/24"]}}]`,
		"/shodan/alert/a1/info":   `{"id":"a1","name":"n","created":"2026-01-01","filters":{"ip":["192.0.2.0/24"]}}`,
		"/shodan/alert":           `{"id":"a1","name":"n","filters":{"ip":["192.0.2.0/24"]}}`,
		"/api-info":               `{"plan":"dev","query_credits":1}`,
		"/tools/myip":             `"203.0.113.7"`,
	}
	body, ok := bodies[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = fmt.Fprint(w, body)
}

// cli runs the CLI against handler and reports how many requests it received.
func cli(t *testing.T, handler http.HandlerFunc, stdin string, args ...string) (string, int, error) {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	c := shodan.NewClient("k", shodan.WithBaseURL(srv.URL), shodan.WithInternetDBURL(srv.URL))
	var out bytes.Buffer
	err := run(context.Background(), args, func(string) string { return "k" }, strings.NewReader(stdin),
		&out, io.Discard, func(string) *shodan.Client { return c }, 0, 0)
	return out.String(), int(requests.Load()), err
}

func with(base []string, extra ...string) []string {
	return slices.Concat(base, extra)
}

func TestCommandsReportAPIErrors(t *testing.T) {
	denied := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"error":"Invalid API key"}`)
	}
	for _, args := range slices.Concat(apiCommands, [][]string{{"alert", "delete", "a1"}}) {
		out, requests, err := cli(t, denied, "", args...)
		if err == nil || !strings.Contains(err.Error(), "Invalid API key") {
			t.Errorf("%v: error = %v, want the API message", args, err)
		}
		if requests != 1 || out != "" {
			t.Errorf("%v: requests = %d, output = %q; a 401 must not be retried or printed", args, requests, out)
		}
	}
}

func TestCommandsRejectTraversalBeforeCallingAPI(t *testing.T) {
	for _, base := range apiCommands {
		args := with(base, "--out", "../escape.json")
		_, requests, err := cli(t, fakeShodan, "", args...)
		if err == nil || requests != 0 {
			t.Errorf("%v: error = %v, requests = %d; want rejection without spending credits", args, err, requests)
		}
	}
}

func TestCommandsSaveJSONWithOut(t *testing.T) {
	for _, base := range apiCommands {
		path := filepath.Join(t.TempDir(), "out.json")
		out, _, err := cli(t, fakeShodan, "", with(base, "--out", path)...)
		if err != nil {
			t.Errorf("%v: error = %v", base, err)
			continue
		}
		if !strings.Contains(out, "Saved") {
			t.Errorf("%v: text output does not mention the saved file: %q", base, out)
		}
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil || !json.Valid(data) {
			t.Errorf("%v: saved file invalid: %v %q", base, err, data)
		}
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Errorf("%v: file mode = %v, want owner only", base, info.Mode().Perm())
		}
	}
}

func TestCommandsReportUnwritableOut(t *testing.T) {
	dir := t.TempDir() // a directory cannot be written as a file
	for _, base := range apiCommands {
		if _, _, err := cli(t, fakeShodan, "", with(base, "--out", dir)...); err == nil || !strings.Contains(err.Error(), "write output file") {
			t.Errorf("%v: error = %v, want a write error", base, err)
		}
	}
}

func TestCommandsPrintValidJSON(t *testing.T) {
	for _, base := range apiCommands {
		out, _, err := cli(t, fakeShodan, "", with(base, "--format", "json")...)
		if err != nil || !json.Valid([]byte(out)) {
			t.Errorf("%v: error = %v, output = %q", base, err, out)
		}
	}
}

func TestCommandsRejectBadArguments(t *testing.T) {
	for _, base := range apiCommands {
		for _, extra := range [][]string{{"--bogus"}, {"--format", "xml"}, {"--out"}} {
			args := with(base, extra...)
			if _, requests, err := cli(t, fakeShodan, "", args...); err == nil || requests != 0 {
				t.Errorf("%v: error = %v, requests = %d", args, err, requests)
			}
		}
	}
	for _, args := range [][]string{
		{"scan"},
		{"scan", "nope"},
		{"scan", "status"},
		{"scan", "status", "a", "b"},
		{"scan", "submit"},
		{"alert"},
		{"alert", "nope"},
		{"alert", "info"},
		{"alert", "info", "a", "b"},
		{"alert", "delete"},
		{"alert", "delete", "a", "b"},
		{"alert", "delete", "--force"},
		{"alert", "create", "192.0.2.0/24"},
		{"alert", "create", "--name", "n"},
		{"alert", "create", "--name", "n", "--expires", "-1", "192.0.2.0/24"},
		{"info", "extra"},
		{"myip", "extra"},
		{"resolve", "--input", ""},
		{"host", "--input=a", "--input=b"},
		{"search", "--fields", "nope", "q"},
		{"search", "--all=1", "q"},
		{"count", "--facets", ",", "q"},
	} {
		if _, requests, err := cli(t, fakeShodan, "", args...); err == nil || requests != 0 {
			t.Errorf("%v: error = %v, requests = %d; want rejection", args, err, requests)
		}
	}
}

func TestCommandsReadTargetsFromStdinAndFiles(t *testing.T) {
	commands := map[string][]string{
		"1.2.3.4":      {"reverse", "--input", "-"},
		"example.com":  {"resolve", "--input", "-"},
		"192.0.2.0/24": {"alert", "create", "--name", "n", "--input", "-"},
		"1.2.3.4\n":    {"scan", "submit", "--input=-"},
	}
	for stdin, args := range commands {
		if out, requests, err := cli(t, fakeShodan, "# comment\n\n"+stdin+"\n", args...); err != nil || requests != 1 || out == "" {
			t.Errorf("%v: requests = %d, output = %q, error = %v", args, requests, out, err)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing.txt")
	for _, base := range [][]string{{"reverse"}, {"resolve"}, {"internetdb"}, {"host"}, {"scan", "submit"}, {"alert", "create", "--name", "n"}} {
		if _, requests, err := cli(t, fakeShodan, "", with(base, "--input", missing)...); err == nil || requests != 0 {
			t.Errorf("%v: error = %v, requests = %d", base, err, requests)
		}
	}
}

func TestCommandTextOutput(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"count", "--facets", "org", "q"}, []string{"Total results: 1", "Facet: org", "Acme"}},
		{[]string{"scan", "status", "s1"}, []string{"Status:  DONE", "Count:   1", "Created: 2026-01-01"}},
		{[]string{"scan", "list"}, []string{"Total scans: 1", "s1"}},
		{[]string{"alert", "info", "a1"}, []string{"Name:    n", "Created: 2026-01-01", "192.0.2.0/24"}},
		{[]string{"info"}, []string{"Plan:          dev", "Query Credits: 1"}},
		{[]string{"myip"}, []string{"203.0.113.7"}},
		{[]string{"resolve", "--format", "tsv", "example.com"}, []string{"hostname\tip", "example.com\t1.2.3.4"}},
	} {
		out, _, err := cli(t, fakeShodan, "", tc.args...)
		if err != nil {
			t.Errorf("%v: error = %v", tc.args, err)
		}
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%v: output missing %q: %q", tc.args, want, out)
			}
		}
	}

	empty := func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, `[]`) }
	if out, _, err := cli(t, empty, "", "alert", "list"); err != nil || !strings.Contains(out, "No network alerts") {
		t.Errorf("empty alert list: %q, %v", out, err)
	}
}

func TestMainExitCode(t *testing.T) {
	args, stdout, stderr := os.Args, os.Stdout, os.Stderr
	t.Cleanup(func() { os.Args, os.Stdout, os.Stderr = args, stdout, stderr })
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = devNull.Close() })
	os.Stdout, os.Stderr = devNull, devNull

	for _, tc := range []struct {
		command string
		want    int
	}{{"version", 0}, {"no-such-command", 1}} {
		os.Args = []string{"shodan-go", tc.command}
		if got := mainExit(); got != tc.want {
			t.Errorf("mainExit(%s) = %d, want %d", tc.command, got, tc.want)
		}
	}
}
