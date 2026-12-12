package shodan_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

func TestGetAPIInfo(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		body        any
		rawBody     string
		wantErr     bool
		wantMsg     string
		wantCredits int
	}{
		{
			name:        "success",
			statusCode:  http.StatusOK,
			body:        shodan.APIInfo{QueryCredits: 42, ScanCredits: 10, Plan: "dev", Unlocked: true},
			wantCredits: 42,
		},
		{
			name:       "api error 403 includes json error message",
			statusCode: http.StatusForbidden,
			body:       map[string]string{"error": "Access denied"},
			wantErr:    true,
			wantMsg:    "Access denied",
		},
		{
			name:       "invalid json response",
			statusCode: http.StatusOK,
			rawBody:    "not-json",
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api-info" {
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
				if r.URL.Query().Get("key") == "" {
					t.Error("missing key query param")
				}
				if r.Header.Get("User-Agent") == "" {
					t.Error("missing User-Agent header")
				}
				w.WriteHeader(tt.statusCode)
				if tt.rawBody != "" {
					_, _ = w.Write([]byte(tt.rawBody))
					return
				}
				_ = json.NewEncoder(w).Encode(tt.body)
			}))
			defer ts.Close()

			c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
			info, err := c.GetAPIInfo(context.Background())
			if (err != nil) != tt.wantErr {
				t.Fatalf("GetAPIInfo() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantMsg != "" && !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("error %q missing expected message %q", err.Error(), tt.wantMsg)
			}
			if !tt.wantErr && info.QueryCredits != tt.wantCredits {
				t.Errorf("QueryCredits = %d, want %d", info.QueryCredits, tt.wantCredits)
			}
		})
	}
}

func TestClientOptions(t *testing.T) {
	var gotUA string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`"1.2.3.4"`))
	}))
	defer ts.Close()

	customHTTP := &http.Client{Timeout: 5 * time.Second}
	c := shodan.NewClient(
		"test-key",
		shodan.WithBaseURL(ts.URL+"/"),
		shodan.WithHTTPClient(customHTTP),
		shodan.WithTimeout(10*time.Second),
		shodan.WithUserAgent("custom-agent/1.0"),
	)
	ip, err := c.MyIP(context.Background())
	if err != nil {
		t.Fatalf("MyIP() unexpected error: %v", err)
	}
	if ip != "1.2.3.4" {
		t.Errorf("MyIP() = %q, want 1.2.3.4", ip)
	}
	if gotUA != "custom-agent/1.0" {
		t.Errorf("User-Agent = %q, want custom-agent/1.0", gotUA)
	}
	if customHTTP.Timeout != 10*time.Second {
		t.Errorf("Timeout = %v, want 10s", customHTTP.Timeout)
	}
}

func TestAPIErrorAndRetryAfter(t *testing.T) {
	t.Run("429 with Retry-After seconds is retryable", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"Rate limit exceeded"}`))
		}))
		defer ts.Close()

		c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
		_, err := c.GetAPIInfo(context.Background())
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var apiErr *shodan.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *shodan.APIError, got %T: %v", err, err)
		}
		if apiErr.StatusCode != http.StatusTooManyRequests {
			t.Errorf("StatusCode = %d, want 429", apiErr.StatusCode)
		}
		if apiErr.Message != "Rate limit exceeded" {
			t.Errorf("Message = %q, want Rate limit exceeded", apiErr.Message)
		}
		if apiErr.RetryAfter != 5*time.Second {
			t.Errorf("RetryAfter = %v, want 5s", apiErr.RetryAfter)
		}
		if !apiErr.IsRetryable() || !shodan.IsRetryableError(err) {
			t.Error("expected 429 error to be retryable")
		}
	})

	t.Run("401 is not retryable", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Invalid API key"}`))
		}))
		defer ts.Close()

		c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
		_, err := c.GetAPIInfo(context.Background())
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if shodan.IsRetryableError(err) {
			t.Error("expected 401 error not to be retryable")
		}
	})

	t.Run("context canceled is not retryable", func(t *testing.T) {
		if shodan.IsRetryableError(context.Canceled) {
			t.Error("context.Canceled must not be retryable")
		}
		if shodan.IsRetryableError(nil) {
			t.Error("nil error must not be retryable")
		}
	})
}

func TestGetAPIInfo_KeyNotInError(t *testing.T) {
	c := shodan.NewClient("super-secret-key", shodan.WithBaseURL("http://127.0.0.1:1"))
	_, err := c.GetAPIInfo(context.Background())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if strings.Contains(err.Error(), "super-secret-key") {
		t.Errorf("API key leaked in error message: %v", err)
	}
}

func TestSearchHosts(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		facets     []string
		wantFacets string
		wantErr    bool
		wantCount  int
		wantTotal  int
	}{
		{
			name:       "success single match",
			statusCode: http.StatusOK,
			body:       `{"matches":[{"ip_str":"1.2.3.4","port":80}],"total":1}`,
			wantCount:  1,
			wantTotal:  1,
		},
		{
			name:       "success with facets",
			statusCode: http.StatusOK,
			body:       `{"matches":[{"ip_str":"1.2.3.4","port":80}],"total":1,"facets":{"port":[{"value":80,"count":1}]}}`,
			facets:     []string{"country:10", "port:5"},
			wantFacets: "country:10,port:5",
			wantCount:  1,
			wantTotal:  1,
		},
		{
			name:       "success empty matches",
			statusCode: http.StatusOK,
			body:       `{"matches":[],"total":0}`,
			wantCount:  0,
			wantTotal:  0,
		},
		{
			name:       "api error 401",
			statusCode: http.StatusUnauthorized,
			body:       `{"error":"Invalid API key"}`,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.URL.Path, "/shodan/host/search") {
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
				if r.URL.Query().Get("key") == "" {
					t.Error("missing key query param")
				}
				if r.URL.Query().Get("query") == "" {
					t.Error("missing query param")
				}
				if got := r.URL.Query().Get("facets"); got != tt.wantFacets {
					t.Errorf("facets = %q, want %q", got, tt.wantFacets)
				}
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer ts.Close()

			c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
			result, err := c.SearchHosts(context.Background(), "nginx", 1, tt.facets...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("SearchHosts() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr {
				if len(result.Matches) != tt.wantCount {
					t.Errorf("len(Matches) = %d, want %d", len(result.Matches), tt.wantCount)
				}
				if result.Total != tt.wantTotal {
					t.Errorf("Total = %d, want %d", result.Total, tt.wantTotal)
				}
			}
		})
	}
}

func TestSearchHosts_PageNormalization(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page != "1" {
			t.Errorf("expected page=1 for page<=0 input, got %q", page)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"matches":[],"total":0}`))
	}))
	defer ts.Close()

	c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
	_, err := c.SearchHosts(context.Background(), "query", 0)
	if err != nil {
		t.Fatalf("SearchHosts() unexpected error: %v", err)
	}
}

func TestGetHostByIP(t *testing.T) {
	tests := []struct {
		name       string
		ip         string
		opts       shodan.HostOptions
		statusCode int
		body       string
		wantErr    bool
		wantIP     string
		wantVulns  int
	}{
		{
			name:       "success with vulns and tags",
			ip:         "1.2.3.4",
			statusCode: http.StatusOK,
			body:       `{"ip_str":"1.2.3.4","org":"ExampleCorp","ports":[80,443],"tags":["cloud"],"vulns":["CVE-2024-0001"]}`,
			wantIP:     "1.2.3.4",
			wantVulns:  1,
		},
		{
			name:       "success with history and minify options",
			ip:         "8.8.8.8",
			opts:       shodan.HostOptions{History: true, Minify: true},
			statusCode: http.StatusOK,
			body:       `{"ip_str":"8.8.8.8","org":"Google","ports":[53]}`,
			wantIP:     "8.8.8.8",
		},
		{
			name:       "not found",
			ip:         "0.0.0.0",
			statusCode: http.StatusNotFound,
			body:       `{"error":"No information available for that IP."}`,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("key") == "" {
					t.Error("missing key query param")
				}
				if !strings.Contains(r.URL.Path, tt.ip) {
					t.Errorf("IP %q not found in path %q", tt.ip, r.URL.Path)
				}
				if tt.opts.History && r.URL.Query().Get("history") != "true" {
					t.Errorf("expected history=true, got %q", r.URL.Query().Get("history"))
				}
				if tt.opts.Minify && r.URL.Query().Get("minify") != "true" {
					t.Errorf("expected minify=true, got %q", r.URL.Query().Get("minify"))
				}
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer ts.Close()

			c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
			var (
				host *shodan.Host
				err  error
			)
			if tt.opts.History || tt.opts.Minify {
				host, err = c.GetHostByIPWithOptions(context.Background(), tt.ip, tt.opts)
			} else {
				host, err = c.GetHostByIP(context.Background(), tt.ip)
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("GetHostByIP(%q) error = %v, wantErr %v", tt.ip, err, tt.wantErr)
			}
			if !tt.wantErr {
				if host.IPString != tt.wantIP {
					t.Errorf("IPString = %q, want %q", host.IPString, tt.wantIP)
				}
				if len(host.Vulns) != tt.wantVulns {
					t.Errorf("len(Vulns) = %d, want %d", len(host.Vulns), tt.wantVulns)
				}
			}
		})
	}
}

func TestFacetCountValueString(t *testing.T) {
	tests := []struct {
		name string
		val  any
		want string
	}{
		{name: "string", val: "US", want: "US"},
		{name: "integer float64", val: float64(443), want: "443"},
		{name: "fractional float64", val: 1.5, want: "1.5"},
		{name: "nil", val: nil, want: ""},
		{name: "bool", val: true, want: "true"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := shodan.FacetCount{Value: tt.val, Count: 1}
			if got := f.ValueString(); got != tt.want {
				t.Errorf("ValueString() = %q, want %q", got, tt.want)
			}
		})
	}
}
