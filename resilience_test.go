package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"strings"
	"sync"
	"testing"

	shodan "github.com/mar0ls/shodan_go/api"
)

// runAgainst runs the CLI against handler with retry delays disabled.
func runAgainst(t *testing.T, handler http.HandlerFunc, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := shodan.NewClient("k", shodan.WithBaseURL(srv.URL), shodan.WithInternetDBURL(srv.URL))
	var out, errOut bytes.Buffer
	err = run(context.Background(), args, func(string) string { return "k" }, strings.NewReader(""),
		&out, &errOut, func(string) *shodan.Client { return c }, 0, 0)
	return out.String(), errOut.String(), err
}

func noData(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNotFound)
	_, _ = fmt.Fprint(w, `{"detail":"No information available"}`)
}

func TestInternetDBBatchSkipsAddressesWithoutData(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/10.0.0.1" {
			noData(w)
			return
		}
		_, _ = fmt.Fprint(w, `{"ip":"8.8.8.8","ports":[53]}`)
	}
	out, errOut, err := runAgainst(t, handler, "internetdb", "--format", "csv", "--fields", "ip", "10.0.0.1", "8.8.8.8")
	if err != nil || out != "ip\n8.8.8.8\n" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if !strings.Contains(errOut, "no InternetDB data for 10.0.0.1") {
		t.Errorf("stderr = %q, want a notice about 10.0.0.1", errOut)
	}

	if out, _, err = runAgainst(t, handler, "internetdb", "--format", "json", "10.0.0.1", "10.0.0.1", "8.8.8.8"); err != nil || !strings.HasPrefix(out, "[") {
		t.Errorf("json batch: out = %q, err = %v", out, err)
	}
	if _, _, err = runAgainst(t, handler, "internetdb", "10.0.0.1"); err == nil {
		t.Error("single lookup without data: want error")
	}
}

func TestLookupsRetryAfterRateLimit(t *testing.T) {
	for _, tc := range []struct {
		body string
		args []string
	}{
		{`{"ip_str":"8.8.8.8"}`, []string{"host", "8.8.8.8"}},
		{`{"ip":"8.8.8.8"}`, []string{"internetdb", "8.8.8.8"}},
		{`{"total":0,"matches":[]}`, []string{"search", "nginx"}},
		{`{"total":0,"matches":[]}`, []string{"search", "--facets", "org", "nginx"}},
	} {
		var mu sync.Mutex
		var facets []string
		_, _, err := runAgainst(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			facets = append(facets, r.URL.Query().Get("facets"))
			if len(facets) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = fmt.Fprint(w, tc.body)
		}, tc.args...)
		if err != nil || len(facets) != 2 || facets[0] != facets[1] {
			t.Errorf("%v: facets per request = %q, err = %v", tc.args, facets, err)
		}
	}
}

func TestResolveBuildInfo(t *testing.T) {
	installed := &debug.BuildInfo{Main: debug.Module{Version: "v1.2.0"}}
	local := &debug.BuildInfo{
		Main:     debug.Module{Version: "(devel)"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "0123456789abcdef"}, {Key: "vcs.time", Value: "2026-01-02T03:04:05Z"}},
	}
	for _, tc := range []struct {
		name                  string
		version, commit, date string
		info                  *debug.BuildInfo
		wantV, wantC, wantD   string
	}{
		{"go install", "dev", "none", "unknown", installed, "v1.2.0", "none", "unknown"},
		{"local build", "dev", "none", "unknown", local, "dev", "0123456", "2026-01-02T03:04:05Z"},
		{"ldflags win", "v9", "abc", "today", installed, "v9", "abc", "today"},
		{"no build info", "dev", "none", "unknown", nil, "dev", "none", "unknown"},
	} {
		v, c, d := resolveBuildInfo(tc.version, tc.commit, tc.date, tc.info)
		if v != tc.wantV || c != tc.wantC || d != tc.wantD {
			t.Errorf("%s: got %s %s %s", tc.name, v, c, d)
		}
	}
}
