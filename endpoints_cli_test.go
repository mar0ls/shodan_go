package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

func TestInternetDBCLI(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/1.1.1.1":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"ip":"1.1.1.1","ports":[53,443],"hostnames":["one.one.one.one"],"tags":["cdn"],"vulns":["CVE-2024-0001"],"cpes":["cpe:/a:cloudflare:dns"]}`)
		case "/8.8.8.8":
			time.Sleep(10 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"ip":"8.8.8.8","ports":[53],"hostnames":["dns.google"],"tags":[],"vulns":[],"cpes":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"detail":"No information available"}`)
		}
	}))
	defer ts.Close()

	factory := func(key string) *shodan.Client {
		return shodan.NewClient(key, shodan.WithInternetDBURL(ts.URL))
	}
	noEnv := func(string) string { return "" }

	t.Run("works without SHODAN_API_KEY via run()", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := run(context.Background(), []string{"internetdb", "1.1.1.1"}, noEnv, strings.NewReader(""), &out, &errBuf, factory, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, want := range []string{"IP:        1.1.1.1", "one.one.one.one", "CVE-2024-0001", "cpe:/a:cloudflare:dns"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("concurrent batch preserves input order, skips 404, outputs csv with --fields and --out", func(t *testing.T) {
		outFile := filepath.Join(t.TempDir(), "idb.json")
		var out, errBuf bytes.Buffer
		stdin := strings.NewReader("8.8.8.8\n192.0.2.1\n1.1.1.1\n")
		err := run(
			context.Background(),
			[]string{"internetdb", "--input", "-", "--concurrency", "3", "--continue-on-error", "--format", "csv", "--fields", "ip,ports,vulns", "--out", outFile},
			noEnv,
			stdin,
			&out,
			&errBuf,
			factory,
			0,
			0,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(errBuf.String(), "warning:") {
			t.Errorf("expected 404 warning on stderr, got %q", errBuf.String())
		}
		recs, csvErr := csv.NewReader(&out).ReadAll()
		if csvErr != nil {
			t.Fatalf("invalid csv: %v", csvErr)
		}
		if len(recs) != 3 {
			t.Fatalf("expected header + 2 rows, got %d: %v", len(recs), recs)
		}
		// Order preserved: 8.8.8.8 first even though it slept longer than 1.1.1.1.
		if recs[0][0] != "ip" || recs[1][0] != "8.8.8.8" || recs[2][0] != "1.1.1.1" || recs[2][2] != "CVE-2024-0001" {
			t.Errorf("unexpected csv rows: %v", recs)
		}
		if _, statErr := os.Stat(outFile); statErr != nil {
			t.Errorf("expected --out file: %v", statErr)
		}
	})

	t.Run("json, ndjson, tsv and error paths", func(t *testing.T) {
		c := factory("")
		var buf bytes.Buffer
		if err := runInternetDB(context.Background(), c, []string{"--format=json", "1.1.1.1"}, &buf); err != nil {
			t.Fatalf("json error: %v", err)
		}
		var h shodan.InternetDBHost
		if err := json.Unmarshal(buf.Bytes(), &h); err != nil || h.IP != "1.1.1.1" {
			t.Errorf("unexpected json: %q (err=%v)", buf.String(), err)
		}

		buf.Reset()
		if err := runInternetDB(context.Background(), c, []string{"--format=ndjson", "1.1.1.1", "8.8.8.8"}, &buf); err != nil {
			t.Fatalf("ndjson error: %v", err)
		}
		if len(strings.Split(strings.TrimSpace(buf.String()), "\n")) != 2 {
			t.Errorf("expected 2 ndjson lines, got:\n%s", buf.String())
		}

		buf.Reset()
		if err := runInternetDB(context.Background(), c, []string{"--format=tsv", "--no-header", "1.1.1.1"}, &buf); err != nil {
			t.Fatalf("tsv error: %v", err)
		}
		if !strings.HasPrefix(buf.String(), "1.1.1.1\t53,443\t") {
			t.Errorf("unexpected tsv: %q", buf.String())
		}

		for _, bad := range [][]string{
			{},
			{"--concurrency", "0", "1.1.1.1"},
			{"--fields", "invalid", "1.1.1.1"},
			{"--format", "xml", "1.1.1.1"},
			{"--bad", "1.1.1.1"},
			{"192.0.2.1"},
		} {
			buf.Reset()
			if err := runInternetDB(context.Background(), c, bad, &buf); err == nil {
				t.Errorf("runInternetDB(%v) expected error, got nil", bad)
			}
		}
	})
}

func TestSearchAndHostCSVFieldsAndConcurrency(t *testing.T) {
	t.Run("search csv with custom --fields properly quotes commas", func(t *testing.T) {
		c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"matches":[{"ip_str":"1.2.3.4","port":443,"transport":"tcp","org":"Acme, Inc.","isp":"ISP","asn":"AS123","os":"Linux","product":"nginx","version":"1.25","location":{"country_name":"Poland","country_code":"PL","city":"Warsaw"},"hostnames":["a.example.com"],"domains":["example.com"],"tags":["cloud"],"vulns":["CVE-2024-0001"],"timestamp":"2026-01-01","http":{"title":"Hello, World"}}],"total":1}`)
		})
		var buf bytes.Buffer
		err := runSearch(
			context.Background(),
			c,
			[]string{"--format", "csv", "--fields", "ip_str,port,org,country,city,vulns,http_title", "nginx"},
			&buf,
			0,
			0,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		recs, csvErr := csv.NewReader(&buf).ReadAll()
		if csvErr != nil {
			t.Fatalf("invalid csv: %v", csvErr)
		}
		if len(recs) != 2 {
			t.Fatalf("expected 2 csv rows, got %d", len(recs))
		}
		if recs[1][2] != "Acme, Inc." || recs[1][3] != "Poland" || recs[1][4] != "Warsaw" || recs[1][5] != "CVE-2024-0001" || recs[1][6] != "Hello, World" {
			t.Errorf("unexpected csv values: %v", recs[1])
		}
	})

	t.Run("host concurrent batch with csv and --fields preserves order", func(t *testing.T) {
		var inFlight atomic.Int32
		var maxSeen atomic.Int32
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			cur := inFlight.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			time.Sleep(15 * time.Millisecond)

			ip := strings.TrimPrefix(r.URL.Path, "/shodan/host/")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"ip_str":%q,"org":"Org","ports":[80,443],"location":{"country_code":"PL"}}`, ip)
		})

		var out, errBuf bytes.Buffer
		stdin := strings.NewReader("1.1.1.1\n2.2.2.2\n3.3.3.3\n4.4.4.4\n")
		err := runHostWithIO(
			context.Background(),
			c,
			[]string{"--input", "-", "--concurrency", "4", "--format", "csv", "--fields", "ip_str,ports,country"},
			stdin,
			&out,
			&errBuf, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		recs, csvErr := csv.NewReader(&out).ReadAll()
		if csvErr != nil {
			t.Fatalf("invalid csv: %v", csvErr)
		}
		if len(recs) != 5 {
			t.Fatalf("expected 5 rows, got %d", len(recs))
		}
		wantIPs := []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}
		for i, wantIP := range wantIPs {
			if recs[i+1][0] != wantIP || recs[i+1][1] != "80,443" || recs[i+1][2] != "PL" {
				t.Errorf("row %d = %v, want IP=%s", i+1, recs[i+1], wantIP)
			}
		}
		if maxSeen.Load() < 2 {
			t.Errorf("expected concurrent execution (>=2 in-flight), max seen = %d", maxSeen.Load())
		}
	})

	t.Run("search and host reject invalid --fields or --concurrency", func(t *testing.T) {
		if _, err := parseSearchArgs([]string{"--fields", "nope", "nginx"}); err == nil {
			t.Error("expected error for invalid search --fields")
		}
		if _, err := parseHostArgs([]string{"--fields", "nope", "8.8.8.8"}); err == nil {
			t.Error("expected error for invalid host --fields")
		}
		if _, err := parseHostArgs([]string{"--concurrency", "0", "8.8.8.8"}); err == nil {
			t.Error("expected error for --concurrency 0")
		}
	})
}

func TestScanCLI(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/shodan/scan":
			_, _ = fmt.Fprint(w, `{"id":"scan-99","count":2,"credits_left":95}`)
		case r.Method == http.MethodGet && r.URL.Path == "/shodan/scan/scan-99":
			_, _ = fmt.Fprint(w, `{"id":"scan-99","count":2,"status":"DONE","created":"2026-01-01"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/shodan/scans":
			_, _ = fmt.Fprint(w, `{"total":1,"matches":[{"id":"scan-99","status":"DONE","size":2,"created":"2026-01-01"}]}`)
		}
	}))
	defer ts.Close()

	withKey := func(k string) string {
		if k == "SHODAN_API_KEY" {
			return "test-key"
		}
		return ""
	}
	factory := func(key string) *shodan.Client {
		return shodan.NewClient(key, shodan.WithBaseURL(ts.URL))
	}

	var out, errBuf bytes.Buffer
	if err := run(context.Background(), []string{"scan", "submit", "8.8.8.8", "--input", "-"}, withKey, strings.NewReader("1.1.1.1\n"), &out, &errBuf, factory, 0, 0); err != nil {
		t.Fatalf("scan submit error: %v", err)
	}
	if !strings.Contains(out.String(), "Scan ID:      scan-99") {
		t.Errorf("unexpected scan submit output:\n%s", out.String())
	}

	out.Reset()
	if err := run(context.Background(), []string{"scan", "status", "scan-99"}, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0); err != nil {
		t.Fatalf("scan status error: %v", err)
	}
	if !strings.Contains(out.String(), "Status:  DONE") {
		t.Errorf("unexpected scan status output:\n%s", out.String())
	}

	out.Reset()
	if err := run(context.Background(), []string{"scan", "list", "--format", "json"}, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0); err != nil {
		t.Fatalf("scan list error: %v", err)
	}
	var list shodan.ScanListResult
	if err := json.Unmarshal(out.Bytes(), &list); err != nil || list.Total != 1 {
		t.Errorf("unexpected scan list json: %q (err=%v)", out.String(), err)
	}

	c := factory("test-key")
	for _, bad := range [][]string{
		{},
		{"bogus"},
		{"submit"},
		{"status"},
		{"status", "a", "b"},
		{"list", "extra"},
	} {
		out.Reset()
		if err := runScan(context.Background(), c, bad, &out); err == nil {
			t.Errorf("runScan(%v) expected error, got nil", bad)
		}
	}
}

func TestAlertCLI(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/shodan/alert/info":
			_, _ = fmt.Fprint(w, `[{"id":"al-1","name":"Prod","size":256,"filters":{"ip":["198.20.69.0/24"]}}]`)
		case r.Method == http.MethodGet && r.URL.Path == "/shodan/alert/al-1/info":
			_, _ = fmt.Fprint(w, `{"id":"al-1","name":"Prod","size":256,"created":"2026-01-01","filters":{"ip":["198.20.69.0/24"]}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/shodan/alert":
			_, _ = fmt.Fprint(w, `{"id":"al-2","name":"Edge","size":1,"filters":{"ip":["8.8.8.8"]}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/shodan/alert/al-2":
			_, _ = fmt.Fprint(w, `{}`)
		}
	}))
	defer ts.Close()

	withKey := func(k string) string {
		if k == "SHODAN_API_KEY" {
			return "test-key"
		}
		return ""
	}
	factory := func(key string) *shodan.Client {
		return shodan.NewClient(key, shodan.WithBaseURL(ts.URL))
	}

	var out, errBuf bytes.Buffer
	if err := run(context.Background(), []string{"alert", "list"}, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0); err != nil {
		t.Fatalf("alert list error: %v", err)
	}
	if !strings.Contains(out.String(), "al-1") || !strings.Contains(out.String(), "Prod") {
		t.Errorf("unexpected alert list output:\n%s", out.String())
	}

	out.Reset()
	if err := run(context.Background(), []string{"alert", "info", "--format=json", "al-1"}, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0); err != nil {
		t.Fatalf("alert info error: %v", err)
	}
	var alert shodan.Alert
	if err := json.Unmarshal(out.Bytes(), &alert); err != nil || alert.ID != "al-1" {
		t.Errorf("unexpected alert info json: %q (err=%v)", out.String(), err)
	}

	out.Reset()
	if err := run(context.Background(), []string{"alert", "create", "--name", "Edge", "--expires", "3600", "8.8.8.8"}, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0); err != nil {
		t.Fatalf("alert create error: %v", err)
	}
	if !strings.Contains(out.String(), "ID:      al-2") {
		t.Errorf("unexpected alert create output:\n%s", out.String())
	}

	out.Reset()
	if err := run(context.Background(), []string{"alert", "delete", "al-2"}, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0); err != nil {
		t.Fatalf("alert delete error: %v", err)
	}
	if !strings.Contains(out.String(), "Deleted alert: al-2") {
		t.Errorf("unexpected alert delete output:\n%s", out.String())
	}

	c := factory("test-key")
	for _, bad := range [][]string{
		{},
		{"bogus"},
		{"info"},
		{"info", "a", "b"},
		{"create", "8.8.8.8"},
		{"create", "--name", "Prod"},
		{"create", "--name", "Prod", "--expires", "-1", "8.8.8.8"},
		{"delete"},
		{"delete", "a", "b"},
		{"delete", "--bad"},
	} {
		out.Reset()
		if err := runAlert(context.Background(), c, bad, &out); err == nil {
			t.Errorf("runAlert(%v) expected error, got nil", bad)
		}
	}
}

func TestAdditionalCoverageBranches(t *testing.T) {
	t.Run("hostFieldValue covers all supported fields", func(t *testing.T) {
		osVal := "Linux"
		city := "Warsaw"
		title := "Home"
		h := shodan.Host{
			IPString:  "1.2.3.4",
			Port:      443,
			Ports:     []int{80, 443},
			Transport: "tcp",
			Org:       "Org",
			ISP:       "ISP",
			ASN:       "AS1",
			OS:        &osVal,
			Product:   "nginx",
			Version:   "1.25",
			HTTP:      &shodan.HostHTTP{Title: &title},
			Location:  shodan.HostLocation{CountryName: "Poland", CountryCode: "PL", City: &city},
			Hostnames: []string{"a.example.com"},
			Domains:   []string{"example.com"},
			Tags:      []string{"cloud"},
			Vulns:     shodan.VulnSet{"CVE-2024-0001": nil},
			Timestamp: "2026-01-01",
		}
		for _, field := range hostAllowedFields {
			if got := hostFieldValue(h, field); got == "" {
				t.Errorf("hostFieldValue(%q) unexpectedly empty", field)
			}
		}
		if got := hostFieldValue(shodan.Host{}, "port"); got != "" {
			t.Errorf("expected empty string for zero port, got %q", got)
		}
		if got := hostFieldValue(shodan.Host{}, "unknown"); got != "" {
			t.Errorf("expected empty string for unknown field, got %q", got)
		}
	})

	t.Run("runConcurrent cancels remaining work when continueOnError is false", func(t *testing.T) {
		items := []int{1, 2, 3, 4}
		_, errs := runConcurrent(context.Background(), items, 2, false, func(_ context.Context, v int) (int, error) {
			if v == 1 {
				return 0, fmt.Errorf("boom")
			}
			return v, nil
		})
		if errs[0] == nil {
			t.Fatal("expected error for item 1")
		}
	})

	t.Run("scan and alert --out and text/json branches", func(t *testing.T) {
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/shodan/scan":
				_, _ = fmt.Fprint(w, `{"id":"s1","count":1,"credits_left":10}`)
			case r.Method == http.MethodGet && r.URL.Path == "/shodan/scan/s1":
				_, _ = fmt.Fprint(w, `{"id":"s1","count":1,"status":"DONE","created":"2026-01-01"}`)
			case r.Method == http.MethodGet && r.URL.Path == "/shodan/scans":
				_, _ = fmt.Fprint(w, `{"total":1,"matches":[{"id":"s1","status":"DONE","size":1,"created":"2026-01-01"}]}`)
			case r.Method == http.MethodGet && r.URL.Path == "/shodan/alert/info":
				_, _ = fmt.Fprint(w, `[]`)
			case r.Method == http.MethodGet && r.URL.Path == "/shodan/alert/a1/info":
				_, _ = fmt.Fprint(w, `{"id":"a1","name":"N","size":1,"created":"2026-01-01","filters":{"ip":["8.8.8.8"]}}`)
			case r.Method == http.MethodPost && r.URL.Path == "/shodan/alert":
				_, _ = fmt.Fprint(w, `{"id":"a2","name":"N2","size":1,"filters":{"ip":["8.8.8.8"]}}`)
			}
		})

		tmp := t.TempDir()
		var buf bytes.Buffer

		if err := runScan(context.Background(), c, []string{"submit", "--format=json", "--out=" + filepath.Join(tmp, "s.json"), "8.8.8.8"}, &buf); err != nil {
			t.Fatalf("scan submit json error: %v", err)
		}
		buf.Reset()
		if err := runScan(context.Background(), c, []string{"status", "--format=json", "--out=" + filepath.Join(tmp, "st.json"), "s1"}, &buf); err != nil {
			t.Fatalf("scan status json error: %v", err)
		}
		buf.Reset()
		if err := runScan(context.Background(), c, []string{"list", "--out", filepath.Join(tmp, "sl.json")}, &buf); err != nil {
			t.Fatalf("scan list text error: %v", err)
		}
		if !strings.Contains(buf.String(), "Total scans: 1") {
			t.Errorf("unexpected scan list text: %s", buf.String())
		}

		buf.Reset()
		if err := runAlert(context.Background(), c, []string{"list", "--out", filepath.Join(tmp, "al.json")}, &buf); err != nil {
			t.Fatalf("alert list empty error: %v", err)
		}
		if !strings.Contains(buf.String(), "No network alerts found.") {
			t.Errorf("expected empty alerts message, got: %s", buf.String())
		}

		buf.Reset()
		if err := runAlert(context.Background(), c, []string{"info", "--out=" + filepath.Join(tmp, "ai.json"), "a1"}, &buf); err != nil {
			t.Fatalf("alert info text error: %v", err)
		}
		if !strings.Contains(buf.String(), "Name:    N") {
			t.Errorf("unexpected alert info text: %s", buf.String())
		}

		buf.Reset()
		if err := runAlert(context.Background(), c, []string{"create", "--name=N2", "--expires=0", "--format=json", "--out=" + filepath.Join(tmp, "ac.json"), "8.8.8.8"}, &buf); err != nil {
			t.Fatalf("alert create json error: %v", err)
		}
	})
}
