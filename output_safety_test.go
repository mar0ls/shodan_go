package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	shodan "github.com/mar0ls/shodan_go/api"
)

// Banner and DNS strings are chosen by whoever runs the scanned host, so they
// must not reach the terminal as control sequences or a spreadsheet as formulas.
const hostile = `=HYPERLINK(1)\u001b[2J\u009b31m\u202e\r\nFORGED`

func hostileClient(t *testing.T) *shodan.Client {
	t.Helper()
	host := fmt.Sprintf(`{"ip_str":"1.2.3.4","port":80,"org":"%[1]s","isp":"%[1]s","product":"%[1]s",
		"country_name":"%[1]s","hostnames":["%[1]s"],"tags":["%[1]s"],"http":{"title":"%[1]s"}}`, hostile)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body string
		switch p := r.URL.Path; {
		case p == "/shodan/host/search":
			body = fmt.Sprintf(`{"total":1,"matches":[%s],"facets":{"org":[{"value":"%s","count":1}]}}`, host, hostile)
		case strings.HasPrefix(p, "/shodan/host/"):
			body = host
		case strings.HasPrefix(p, "/dns/domain/"):
			body = fmt.Sprintf(`{"domain":"example.com","tags":["%[1]s"],"data":[{"subdomain":"%[1]s","type":"TXT","value":"%[1]s"}]}`, hostile)
		case p == "/dns/reverse":
			body = fmt.Sprintf(`{"1.2.3.4":["%s"]}`, hostile)
		default:
			body = fmt.Sprintf(`{"ip":"1.2.3.4","hostnames":["%[1]s"],"tags":["%[1]s"],"cpes":["%[1]s"]}`, hostile)
		}
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return shodan.NewClient("k", shodan.WithBaseURL(srv.URL), shodan.WithInternetDBURL(srv.URL))
}

func runHostile(t *testing.T, args ...string) string {
	t.Helper()
	c := hostileClient(t)
	var out bytes.Buffer
	err := run(context.Background(), args, func(string) string { return "k" }, strings.NewReader(""),
		&out, io.Discard, func(string) *shodan.Client { return c }, 0, 0)
	if err != nil {
		t.Fatalf("run(%v) error = %v", args, err)
	}
	return out.String()
}

func TestTextAndTSVOutputStripControlCharacters(t *testing.T) {
	for _, args := range [][]string{
		{"search", "q"},
		{"search", "--facets", "org", "q"},
		{"search", "--format", "tsv", "q"},
		{"host", "1.2.3.4"},
		{"host", "--format", "tsv", "1.2.3.4"},
		{"internetdb", "1.2.3.4"},
		{"dns", "example.com"},
		{"reverse", "1.2.3.4"},
		{"reverse", "--format", "tsv", "1.2.3.4"},
	} {
		out := runHostile(t, args...)
		if strings.ContainsAny(out, "\x1b\u009b\u202e\r") {
			t.Errorf("%v: control characters in output: %q", args, out)
		}
		if strings.Contains(out, "\nFORGED") {
			t.Errorf("%v: banner data started a new line: %q", args, out)
		}
	}
}

func TestCSVOutputNeutralizesFormulas(t *testing.T) {
	for _, args := range [][]string{
		{"search", "--format", "csv", "--fields", "org,http_title", "q"},
		{"host", "--format", "csv", "--fields", "org,hostnames", "1.2.3.4"},
		{"internetdb", "--format", "csv", "--fields", "hostnames,tags", "1.2.3.4"},
	} {
		rows, err := csv.NewReader(strings.NewReader(runHostile(t, args...))).ReadAll()
		if err != nil || len(rows) != 2 {
			t.Fatalf("%v: rows = %v, err = %v", args, rows, err)
		}
		for _, cell := range rows[1] {
			if !strings.HasPrefix(cell, "'=") || strings.ContainsAny(cell, "\x1b\u009b\u202e\r\n") {
				t.Errorf("%v: unsafe cell %q", args, cell)
			}
		}
	}
}
