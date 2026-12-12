package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

func TestRunCLI(t *testing.T) {
	noEnv := func(string) string { return "" }
	withKey := func(k string) string {
		if k == "SHODAN_API_KEY" {
			return "test-key"
		}
		return ""
	}

	t.Run("help works without API key", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := run(context.Background(), []string{"--help"}, noEnv, strings.NewReader(""), &out, &errBuf, nil, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out.String(), "Usage:") {
			t.Errorf("expected Usage text, got:\n%s", out.String())
		}
	})

	t.Run("version flag and command work without API key", func(t *testing.T) {
		for _, arg := range []string{"version", "--version", "-v"} {
			var out, errBuf bytes.Buffer
			err := run(context.Background(), []string{arg}, noEnv, strings.NewReader(""), &out, &errBuf, nil, 0, 0)
			if err != nil {
				t.Fatalf("arg %q unexpected error: %v", arg, err)
			}
			if !strings.Contains(out.String(), "shodan-go ") {
				t.Errorf("arg %q expected version string, got %q", arg, out.String())
			}
		}
	})

	t.Run("missing API key returns error", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := run(context.Background(), []string{"info"}, noEnv, strings.NewReader(""), &out, &errBuf, nil, 0, 0)
		if err == nil || !strings.Contains(err.Error(), "SHODAN_API_KEY") {
			t.Fatalf("expected SHODAN_API_KEY error, got: %v", err)
		}
	})

	t.Run("unknown command returns error", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := run(context.Background(), []string{"nonexistent"}, withKey, strings.NewReader(""), &out, &errBuf, nil, 0, 0)
		if err == nil || !strings.Contains(err.Error(), "unknown command") {
			t.Fatalf("expected unknown command error, got: %v", err)
		}
	})

	t.Run("search --format json emits pure JSON on stdout without credit banner", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api-info" {
				t.Error("search should not call /api-info automatically")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"matches":[{"ip_str":"1.2.3.4","port":80}],"total":1}`)
		}))
		defer ts.Close()

		factory := func(key string) *shodan.Client {
			return shodan.NewClient(key, shodan.WithBaseURL(ts.URL))
		}
		var out, errBuf bytes.Buffer
		err := run(context.Background(), []string{"search", "--format", "json", "nginx"}, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var payload searchOutput
		if jsonErr := json.Unmarshal(out.Bytes(), &payload); jsonErr != nil {
			t.Fatalf("stdout must be pure valid JSON, got error %v\nstdout:\n%s", jsonErr, out.String())
		}
		if payload.Count != 1 {
			t.Errorf("Count = %d, want 1", payload.Count)
		}
	})

	t.Run("info command returns plan and credits", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api-info" {
				t.Errorf("unexpected path: %s", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"plan":"dev","query_credits":95,"scan_credits":100,"unlocked":true,"https":true,"telnet":false}`)
		}))
		defer ts.Close()

		factory := func(key string) *shodan.Client {
			return shodan.NewClient(key, shodan.WithBaseURL(ts.URL))
		}
		var out, errBuf bytes.Buffer
		err := run(context.Background(), []string{"info"}, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, want := range []string{"Plan:", "dev", "Query Credits: 95", "Scan Credits:  100"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing %q:\n%s", want, out.String())
			}
		}
	})
}

func TestSearchResumeAndCancellation(t *testing.T) {
	t.Run("--page N --all resumes from page N instead of page 1", func(t *testing.T) {
		var requestedPages []string
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			page := r.URL.Query().Get("page")
			requestedPages = append(requestedPages, page)
			w.WriteHeader(http.StatusOK)
			// 450 total => 5 pages total; starting at page 3 should request 3, 4, 5.
			_, _ = fmt.Fprintf(w, `{"matches":[{"ip_str":"10.0.0.%s","port":80}],"total":450}`, page)
		})
		var buf bytes.Buffer
		err := runSearch(context.Background(), c, []string{"--page", "3", "--all", "--format", "json", "nginx"}, &buf, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := "3,4,5"
		if got := strings.Join(requestedPages, ","); got != want {
			t.Fatalf("requested pages = %q, want %q", got, want)
		}
		var payload searchOutput
		if jsonErr := json.Unmarshal(buf.Bytes(), &payload); jsonErr != nil {
			t.Fatalf("invalid json: %v", jsonErr)
		}
		if payload.Page != 3 || payload.FetchedPages != 3 || payload.Partial {
			t.Errorf("unexpected payload metadata: page=%d fetched=%d partial=%v", payload.Page, payload.FetchedPages, payload.Partial)
		}
	})

	t.Run("--page N --all --max-pages M caps relative to start page", func(t *testing.T) {
		var requestedPages []string
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			page := r.URL.Query().Get("page")
			requestedPages = append(requestedPages, page)
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"matches":[{"ip_str":"10.0.0.%s","port":80}],"total":500}`, page)
		})
		var buf bytes.Buffer
		err := runSearch(context.Background(), c, []string{"--page", "2", "--all", "--max-pages", "2", "--format", "json", "nginx"}, &buf, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := "2,3"
		if got := strings.Join(requestedPages, ","); got != want {
			t.Fatalf("requested pages = %q, want %q", got, want)
		}
		var payload searchOutput
		if jsonErr := json.Unmarshal(buf.Bytes(), &payload); jsonErr != nil {
			t.Fatalf("invalid json: %v", jsonErr)
		}
		if !payload.Partial || payload.FetchedPages != 2 {
			t.Errorf("expected partial=true fetched=2, got partial=%v fetched=%d", payload.Partial, payload.FetchedPages)
		}
	})

	t.Run("search with --facets renders facet counts in text and JSON", func(t *testing.T) {
		var gotFacets string
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotFacets = r.URL.Query().Get("facets")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"matches":[{"ip_str":"1.2.3.4","port":443}],"total":1,"facets":{"port":[{"value":443,"count":1}]}}`)
		})
		var buf bytes.Buffer
		err := runSearch(context.Background(), c, []string{"--facets", "country:5,port:5", "nginx"}, &buf, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotFacets != "country:5,port:5" {
			t.Errorf("facets param = %q, want country:5,port:5", gotFacets)
		}
		if !strings.Contains(buf.String(), "Facet: port") || !strings.Contains(buf.String(), "443") {
			t.Errorf("expected facet output in text mode, got:\n%s", buf.String())
		}
	})

	t.Run("canceled context during inter-page pause preserves partial results", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"matches":[{"ip_str":"1.2.3.4","port":80}],"total":250}`)
			if r.URL.Query().Get("page") == "1" {
				// Cancel shortly after page 1 finishes so cancellation hits the inter-page pause.
				time.AfterFunc(15*time.Millisecond, cancel)
			}
		})
		outFile := filepath.Join(t.TempDir(), "partial.json")
		var buf bytes.Buffer
		err := runSearch(ctx, c, []string{"--all", "--format", "json", "--out", outFile, "nginx"}, &buf, 2*time.Second, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var payload searchOutput
		if jsonErr := json.Unmarshal(buf.Bytes(), &payload); jsonErr != nil {
			t.Fatalf("invalid json: %v", jsonErr)
		}
		if !payload.Partial || payload.Count != 1 {
			t.Fatalf("expected partial=true count=1, got partial=%v count=%d", payload.Partial, payload.Count)
		}
		if _, statErr := os.Stat(outFile); statErr != nil {
			t.Fatalf("expected partial output file to be written: %v", statErr)
		}
	})
}

func TestFetchPageWithRetrySmartErrors(t *testing.T) {
	t.Run("non-retryable 401 fails immediately without retrying", func(t *testing.T) {
		calls := 0
		c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"error":"Invalid API key"}`)
		})
		_, err := fetchPageWithRetry(context.Background(), c, "nginx", 2, time.Millisecond)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if calls != 1 {
			t.Errorf("expected 1 call for non-retryable 401, got %d", calls)
		}
		if !strings.Contains(err.Error(), "Invalid API key") {
			t.Errorf("expected API error message preserved, got: %v", err)
		}
	})

	t.Run("429 Too Many Requests is retried", func(t *testing.T) {
		calls := 0
		c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			if calls == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = fmt.Fprint(w, `{"error":"Rate limit"}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"matches":[],"total":0}`)
		})
		_, err := fetchPageWithRetry(context.Background(), c, "nginx", 2, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 2 {
			t.Errorf("expected 2 calls for 429 retry, got %d", calls)
		}
	})
}

func TestHostEnhancements(t *testing.T) {
	t.Run("prints tags and vulns and sends history/minify params", func(t *testing.T) {
		var gotHistory, gotMinify string
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotHistory = r.URL.Query().Get("history")
			gotMinify = r.URL.Query().Get("minify")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"ip_str":"8.8.8.8","org":"Google","isp":"Google","tags":["dns","cloud"],"vulns":["CVE-2024-0001"],"ports":[53]}`)
		})
		outFile := filepath.Join(t.TempDir(), "host.json")
		var buf bytes.Buffer
		err := runHost(context.Background(), c, []string{"--history", "--minify", "--out", outFile, "8.8.8.8"}, &buf)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotHistory != "true" || gotMinify != "true" {
			t.Errorf("expected history=true minify=true, got history=%q minify=%q", gotHistory, gotMinify)
		}
		out := buf.String()
		for _, want := range []string{"Tags:    dns, cloud", "Vulns:   CVE-2024-0001"} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %q in output:\n%s", want, out)
			}
		}
		data, err := os.ReadFile(outFile) //nolint:gosec // G304: test temp dir
		if err != nil {
			t.Fatalf("expected --out file: %v", err)
		}
		var h shodan.Host
		if err := json.Unmarshal(data, &h); err != nil {
			t.Fatalf("invalid host JSON: %v", err)
		}
		if h.IPString != "8.8.8.8" {
			t.Errorf("saved IP = %q, want 8.8.8.8", h.IPString)
		}
	})

	t.Run("batch --input with --continue-on-error skips 404 and emits ndjson", func(t *testing.T) {
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/1.1.1.1") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = fmt.Fprint(w, `{"error":"No information available for that IP."}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"ip_str":"8.8.8.8","org":"Google","ports":[53]}`)
		})
		var out, errBuf bytes.Buffer
		stdin := strings.NewReader("1.1.1.1\n8.8.8.8\n")
		err := runHostWithIO(context.Background(), c, []string{"--input", "-", "--continue-on-error", "--format", "ndjson"}, stdin, &out, &errBuf, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(errBuf.String(), "warning:") {
			t.Errorf("expected warning on stderr, got: %q", errBuf.String())
		}
		var h shodan.Host
		if jsonErr := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &h); jsonErr != nil {
			t.Fatalf("expected valid ndjson line, got %v: %q", jsonErr, out.String())
		}
		if h.IPString != "8.8.8.8" {
			t.Errorf("got IP %q, want 8.8.8.8", h.IPString)
		}
	})
}

func TestCountFacetsAndJSON(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("facets"); got != "country:10,port:5" {
			t.Errorf("facets = %q, want country:10,port:5", got)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `{"total":500,"facets":{"country":[{"value":"PL","count":120}],"port":[{"value":443,"count":400}]}}`)
	})

	var textBuf bytes.Buffer
	if err := runCount(context.Background(), c, []string{"--facets", "country:10,port:5", "nginx"}, &textBuf); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"Total results: 500", "Facet: country", "PL", "Facet: port", "443"} {
		if !strings.Contains(textBuf.String(), want) {
			t.Errorf("text output missing %q:\n%s", want, textBuf.String())
		}
	}

	outFile := filepath.Join(t.TempDir(), "count.json")
	var jsonBuf bytes.Buffer
	if err := runCount(context.Background(), c, []string{"--facets=country:10,port:5", "--format", "json", "--out", outFile, "nginx"}, &jsonBuf); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var res shodan.CountResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &res); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if res.Total != 500 || len(res.Facets["port"]) != 1 {
		t.Errorf("unexpected count json result: %+v", res)
	}
}

func TestDNSPaginationAndFormats(t *testing.T) {
	calls := 0
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		page := r.URL.Query().Get("page")
		w.WriteHeader(http.StatusOK)
		if page == "" || page == "1" {
			_, _ = fmt.Fprint(w, `{"domain":"example.com","subdomains":["www"],"data":[{"subdomain":"www","type":"A","value":"1.1.1.1"}],"more":true}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"domain":"example.com","subdomains":["api"],"data":[{"subdomain":"api","type":"A","value":"2.2.2.2"}],"more":false}`)
	})

	var buf bytes.Buffer
	if err := runDNS(context.Background(), c, []string{"--all-records", "--format", "json", "example.com"}, &buf); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls != 2 {
		t.Errorf("expected 2 paginated calls, got %d", calls)
	}
	var info shodan.DomainInfo
	if err := json.Unmarshal(buf.Bytes(), &info); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(info.Data) != 2 || len(info.Subdomains) != 2 {
		t.Errorf("expected merged domain info, got data=%d subs=%d", len(info.Data), len(info.Subdomains))
	}

	// --max-pages without --all-records should fail
	if err := runDNS(context.Background(), c, []string{"--max-pages", "2", "example.com"}, &buf); err == nil {
		t.Error("expected error for --max-pages without --all-records")
	}
}

func TestResolveReverseAndMyIPFormats(t *testing.T) {
	t.Run("resolve json and tsv", func(t *testing.T) {
		c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"google.com":"8.8.8.8"}`)
		})
		var jsonBuf bytes.Buffer
		if err := runResolve(context.Background(), c, []string{"--format", "json", "google.com"}, &jsonBuf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var m map[string]string
		if err := json.Unmarshal(jsonBuf.Bytes(), &m); err != nil || m["google.com"] != "8.8.8.8" {
			t.Errorf("unexpected resolve json: %q (err=%v)", jsonBuf.String(), err)
		}

		var tsvBuf bytes.Buffer
		if err := runResolve(context.Background(), c, []string{"--format", "tsv", "--no-header", "google.com"}, &tsvBuf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.TrimSpace(tsvBuf.String()) != "google.com\t8.8.8.8" {
			t.Errorf("unexpected tsv: %q", tsvBuf.String())
		}
	})

	t.Run("reverse json and tsv", func(t *testing.T) {
		c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"8.8.8.8":["dns.google"]}`)
		})
		var jsonBuf bytes.Buffer
		if err := runReverse(context.Background(), c, []string{"--format", "json", "8.8.8.8"}, &jsonBuf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var m map[string][]string
		if err := json.Unmarshal(jsonBuf.Bytes(), &m); err != nil || len(m["8.8.8.8"]) != 1 {
			t.Errorf("unexpected reverse json: %q (err=%v)", jsonBuf.String(), err)
		}

		var tsvBuf bytes.Buffer
		if err := runReverse(context.Background(), c, []string{"--format", "tsv", "8.8.8.8"}, &tsvBuf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(tsvBuf.String()), "\n")
		if len(lines) != 2 || lines[0] != "ip\thostnames" || lines[1] != "8.8.8.8\tdns.google" {
			t.Errorf("unexpected reverse tsv: %q", tsvBuf.String())
		}
	})

	t.Run("info and myip json", func(t *testing.T) {
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			if r.URL.Path == "/api-info" {
				_, _ = fmt.Fprint(w, `{"plan":"oss","query_credits":10,"scan_credits":5,"unlocked":false,"https":true,"telnet":false}`)
				return
			}
			_, _ = fmt.Fprint(w, `"203.0.113.10"`)
		})

		var infoBuf bytes.Buffer
		if err := runInfo(context.Background(), c, []string{"--format", "json"}, &infoBuf); err != nil {
			t.Fatalf("runInfo error: %v", err)
		}
		var info shodan.APIInfo
		if err := json.Unmarshal(infoBuf.Bytes(), &info); err != nil || info.Plan != "oss" {
			t.Errorf("unexpected info json: %q (err=%v)", infoBuf.String(), err)
		}

		var ipBuf bytes.Buffer
		if err := runMyIP(context.Background(), c, []string{"--format", "json"}, &ipBuf); err != nil {
			t.Fatalf("runMyIP error: %v", err)
		}
		var ipOut struct {
			IP string `json:"ip"`
		}
		if err := json.Unmarshal(ipBuf.Bytes(), &ipOut); err != nil || ipOut.IP != "203.0.113.10" {
			t.Errorf("unexpected myip json: %q (err=%v)", ipBuf.String(), err)
		}
	})
}

func TestParsersEdgeCases(t *testing.T) {
	t.Run("parseHostArgs error paths", func(t *testing.T) {
		badArgs := [][]string{
			{"--input"},
			{"--input", ""},
			{"--input="},
			{"--input", "a", "--input", "b"},
			{"--input=a", "--input=b"},
			{"--format"},
			{"--format", "xml"},
			{"--format=xml"},
			{"--out"},
			{"--unknown"},
		}
		for _, args := range badArgs {
			if _, err := parseHostArgs(args); err == nil {
				t.Errorf("parseHostArgs(%v) expected error, got nil", args)
			}
		}
		opts, err := parseHostArgs([]string{"--input=ips.txt", "--format=json", "--out=out.json", "--history", "--minify", "--continue-on-error"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.Input != "ips.txt" || opts.Format != formatJSON || opts.Out != "out.json" || !opts.History || !opts.Minify || !opts.ContinueOnError {
			t.Errorf("unexpected parsed host options: %+v", opts)
		}
	})

	t.Run("parseCountArgs error paths", func(t *testing.T) {
		badArgs := [][]string{
			{"--facets"},
			{"--facets", " , "},
			{"--facets="},
			{"--format"},
			{"--format", "tsv"},
			{"--format=tsv"},
			{"--out"},
			{"--bad", "nginx"},
		}
		for _, args := range badArgs {
			if _, err := parseCountArgs(args); err == nil {
				t.Errorf("parseCountArgs(%v) expected error, got nil", args)
			}
		}
		opts, err := parseCountArgs([]string{"--facets=country:5", "--format=json", "--out=c.json", "apache"})
		if err != nil || opts.Query != "apache" || opts.Out != "c.json" || opts.Format != formatJSON {
			t.Errorf("unexpected parseCountArgs result: %+v, err=%v", opts, err)
		}
	})

	t.Run("parseDNSArgs error paths", func(t *testing.T) {
		badArgs := [][]string{
			{"--max-pages"},
			{"--max-pages", "0", "example.com"},
			{"--max-pages=abc", "example.com"},
			{"--format"},
			{"--format", "tsv", "example.com"},
			{"--format=tsv", "example.com"},
			{"--out"},
			{"--bad", "example.com"},
		}
		for _, args := range badArgs {
			if _, err := parseDNSArgs(args); err == nil {
				t.Errorf("parseDNSArgs(%v) expected error, got nil", args)
			}
		}
		opts, err := parseDNSArgs([]string{"--all-records", "--max-pages=3", "--format=json", "--out=d.json", "example.com"})
		if err != nil || !opts.AllRecords || opts.MaxPages != 3 || opts.Out != "d.json" {
			t.Errorf("unexpected parseDNSArgs result: %+v, err=%v", opts, err)
		}
	})

	t.Run("parseBatchLookupArgs error paths", func(t *testing.T) {
		badArgs := [][]string{
			{"--input"},
			{"--input", ""},
			{"--input="},
			{"--input", "a", "--input", "b"},
			{"--input=a", "--input=b"},
			{"--format"},
			{"--format", "ndjson"},
			{"--format=ndjson"},
			{"--out"},
			{"--bad"},
		}
		for _, args := range badArgs {
			if _, err := parseBatchLookupArgs(args); err == nil {
				t.Errorf("parseBatchLookupArgs(%v) expected error, got nil", args)
			}
		}
		opts, err := parseBatchLookupArgs([]string{"--input=hosts.txt", "--format=tsv", "--no-header", "--out=r.json", "a.com"})
		if err != nil || opts.Input != "hosts.txt" || opts.Format != formatTSV || !opts.NoHeader || opts.Out != "r.json" {
			t.Errorf("unexpected parseBatchLookupArgs result: %+v, err=%v", opts, err)
		}
	})

	t.Run("parseSimpleFormatArgs error paths", func(t *testing.T) {
		badArgs := [][]string{
			{"--format"},
			{"--format", "tsv"},
			{"--format=tsv"},
			{"--out"},
			{"--bad"},
			{"extra-positional"},
		}
		for _, args := range badArgs {
			if _, err := parseSimpleFormatArgs("info", args); err == nil {
				t.Errorf("parseSimpleFormatArgs(%v) expected error, got nil", args)
			}
		}
		opts, err := parseSimpleFormatArgs("info", []string{"--format=json", "--out=info.json"})
		if err != nil || opts.Format != formatJSON || opts.Out != "info.json" {
			t.Errorf("unexpected parseSimpleFormatArgs result: %+v, err=%v", opts, err)
		}
	})

	t.Run("parseSearchArgs --facets error paths", func(t *testing.T) {
		for _, args := range [][]string{{"--facets"}, {"--facets", " , "}, {"--facets="}} {
			if _, err := parseSearchArgs(args); err == nil {
				t.Errorf("parseSearchArgs(%v) expected error, got nil", args)
			}
		}
	})

	t.Run("host --continue-on-error fails if all IPs fail", func(t *testing.T) {
		c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"error":"not found"}`)
		})
		var out, errBuf bytes.Buffer
		err := runHostWithIO(context.Background(), c, []string{"--input", "-", "--continue-on-error"}, strings.NewReader("1.1.1.1\n"), &out, &errBuf, 0)
		if err == nil {
			t.Fatal("expected error when all IPs fail, got nil")
		}
	})

	t.Run("dns text mode notes more pages available when more=true without --all-records", func(t *testing.T) {
		c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"domain":"example.com","subdomains":["www"],"data":[{"subdomain":"www","type":"A","value":"1.1.1.1"}],"more":true}`)
		})
		outFile := filepath.Join(t.TempDir(), "dns.json")
		var buf bytes.Buffer
		if err := runDNS(context.Background(), c, []string{"--out", outFile, "example.com"}, &buf); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(buf.String(), "additional pages available") {
			t.Errorf("expected additional-pages notice, got:\n%s", buf.String())
		}
	})

	t.Run("run dispatches remaining commands", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			switch {
			case strings.HasPrefix(r.URL.Path, "/shodan/host/count"):
				_, _ = fmt.Fprint(w, `{"total":5}`)
			case strings.HasPrefix(r.URL.Path, "/shodan/host/"):
				_, _ = fmt.Fprint(w, `{"ip_str":"8.8.8.8","org":"Google","ports":[53]}`)
			case strings.HasPrefix(r.URL.Path, "/dns/domain/"):
				_, _ = fmt.Fprint(w, `{"domain":"example.com","data":[]}`)
			case strings.HasPrefix(r.URL.Path, "/dns/resolve"):
				_, _ = fmt.Fprint(w, `{"google.com":"8.8.8.8"}`)
			case strings.HasPrefix(r.URL.Path, "/dns/reverse"):
				_, _ = fmt.Fprint(w, `{"8.8.8.8":["dns.google"]}`)
			case strings.HasPrefix(r.URL.Path, "/tools/myip"):
				_, _ = fmt.Fprint(w, `"1.2.3.4"`)
			}
		}))
		defer ts.Close()

		withKey := func(k string) string {
			if k == "SHODAN_API_KEY" {
				return "k"
			}
			return ""
		}
		factory := func(key string) *shodan.Client {
			return shodan.NewClient(key, shodan.WithBaseURL(ts.URL))
		}
		cmds := [][]string{
			{"host", "8.8.8.8"},
			{"count", "nginx"},
			{"dns", "example.com"},
			{"resolve", "google.com"},
			{"reverse", "8.8.8.8"},
			{"myip"},
		}
		for _, args := range cmds {
			var out, errBuf bytes.Buffer
			if err := run(context.Background(), args, withKey, strings.NewReader(""), &out, &errBuf, factory, 0, 0); err != nil {
				t.Errorf("run(%v) unexpected error: %v", args, err)
			}
		}
	})
}
