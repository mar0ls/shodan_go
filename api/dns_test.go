package shodan_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	shodan "github.com/mar0ls/shodan_go/api"
)

func newTestClientDNS(t *testing.T, handler http.HandlerFunc) *shodan.Client {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
}

func TestGetDomain(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		wantDomain string
		wantSubs   int
		wantErr    bool
	}{
		{
			name:       "success",
			statusCode: http.StatusOK,
			body:       `{"domain":"example.com","subdomains":["www","mail"],"data":[{"subdomain":"www","type":"A","value":"1.2.3.4","last_seen":"2024-01-01"}],"tags":[],"more":false}`,
			wantDomain: "example.com",
			wantSubs:   2,
		},
		{
			name:       "api error",
			statusCode: http.StatusForbidden,
			body:       `{"error":"Forbidden"}`,
			wantErr:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.statusCode)
				_, _ = fmt.Fprint(w, tt.body)
			})
			info, err := c.GetDomain(context.Background(), "example.com")
			if (err != nil) != tt.wantErr {
				t.Fatalf("GetDomain() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if info.Domain != tt.wantDomain {
				t.Errorf("Domain = %q, want %q", info.Domain, tt.wantDomain)
			}
			if len(info.Subdomains) != tt.wantSubs {
				t.Errorf("Subdomains len = %d, want %d", len(info.Subdomains), tt.wantSubs)
			}
		})
	}
}

func TestGetDomainAll(t *testing.T) {
	t.Run("paginates while more is true and dedupes subdomains/tags", func(t *testing.T) {
		var pages []string
		c := newTestClientDNS(t, func(w http.ResponseWriter, r *http.Request) {
			page := r.URL.Query().Get("page")
			if page == "" {
				page = "1"
			}
			pages = append(pages, page)
			w.WriteHeader(http.StatusOK)
			if page == "1" {
				_, _ = fmt.Fprint(w, `{"domain":"example.com","tags":["spf"],"subdomains":["www"],"data":[{"subdomain":"www","type":"A","value":"1.1.1.1"}],"more":true}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"domain":"example.com","tags":["spf","dmarc"],"subdomains":["www","api"],"data":[{"subdomain":"api","type":"A","value":"2.2.2.2"}],"more":false}`)
		})

		info, err := c.GetDomainAll(context.Background(), "example.com", 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(pages) != 2 || pages[0] != "1" || pages[1] != "2" {
			t.Fatalf("expected pages [1 2], got %v", pages)
		}
		if len(info.Data) != 2 {
			t.Errorf("Data len = %d, want 2", len(info.Data))
		}
		if len(info.Subdomains) != 2 {
			t.Errorf("Subdomains = %v, want 2 unique", info.Subdomains)
		}
		if len(info.Tags) != 2 {
			t.Errorf("Tags = %v, want 2 unique", info.Tags)
		}
		if info.More {
			t.Error("expected More=false after final page")
		}
	})

	t.Run("respects maxPages cap", func(t *testing.T) {
		calls := 0
		c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"domain":"example.com","data":[{"subdomain":"a","type":"A","value":"1.1.1.1"}],"more":true}`)
		})

		info, err := c.GetDomainAll(context.Background(), "example.com", 2)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 2 {
			t.Fatalf("expected 2 calls due to maxPages=2, got %d", calls)
		}
		if !info.More {
			t.Error("expected More=true when stopped by maxPages")
		}
	})
}

func TestResolveHostnames(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		c := newTestClientDNS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("hostnames") == "" {
				t.Error("missing hostnames param")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"google.com":"142.250.74.46","cloudflare.com":"104.16.132.229"}`)
		})
		result, err := c.ResolveHostnames(context.Background(), "google.com", "cloudflare.com")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result["google.com"] == "" {
			t.Error("expected IP for google.com")
		}
	})

	t.Run("batches more than 100 hostnames across multiple requests", func(t *testing.T) {
		calls := 0
		c := newTestClientDNS(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			parts := strings.Split(r.URL.Query().Get("hostnames"), ",")
			if len(parts) > 100 {
				t.Errorf("batch size %d exceeds 100", len(parts))
			}
			resp := make(map[string]string, len(parts))
			for _, h := range parts {
				resp[h] = "1.2.3.4"
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)
		})

		hosts := make([]string, 150)
		for i := range hosts {
			hosts[i] = fmt.Sprintf("h%d.example.com", i)
		}
		res, err := c.ResolveHostnames(context.Background(), hosts...)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 2 {
			t.Errorf("expected 2 batched requests for 150 hostnames, got %d", calls)
		}
		if len(res) != 150 {
			t.Errorf("expected 150 resolved entries, got %d", len(res))
		}
	})

	t.Run("empty input skips API call", func(t *testing.T) {
		calls := 0
		c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		})
		res, err := c.ResolveHostnames(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 0 || len(res) != 0 {
			t.Errorf("expected 0 calls and empty map, got calls=%d len=%d", calls, len(res))
		}
	})

	t.Run("api error", func(t *testing.T) {
		c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		})
		_, err := c.ResolveHostnames(context.Background(), "google.com")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

func TestReverseIPs(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		c := newTestClientDNS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("ips") == "" {
				t.Error("missing ips param")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"8.8.8.8":["dns.google"]}`)
		})
		result, err := c.ReverseIPs(context.Background(), "8.8.8.8")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(result["8.8.8.8"]) == 0 {
			t.Error("expected hostnames for 8.8.8.8")
		}
	})

	t.Run("batches more than 100 ips across multiple requests", func(t *testing.T) {
		calls := 0
		c := newTestClientDNS(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			parts := strings.Split(r.URL.Query().Get("ips"), ",")
			if len(parts) > 100 {
				t.Errorf("batch size %d exceeds 100", len(parts))
			}
			resp := make(map[string][]string, len(parts))
			for _, ip := range parts {
				resp[ip] = []string{"ptr.example.com"}
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)
		})

		ips := make([]string, 125)
		for i := range ips {
			ips[i] = fmt.Sprintf("10.0.0.%d", i+1)
		}
		res, err := c.ReverseIPs(context.Background(), ips...)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 2 {
			t.Errorf("expected 2 batched requests for 125 IPs, got %d", calls)
		}
		if len(res) != 125 {
			t.Errorf("expected 125 reverse entries, got %d", len(res))
		}
	})

	t.Run("api error", func(t *testing.T) {
		c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		_, err := c.ReverseIPs(context.Background(), "8.8.8.8")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

func TestMyIP(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `"203.0.113.42"`)
		})
		ip, err := c.MyIP(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ip != "203.0.113.42" {
			t.Errorf("MyIP() = %q, want %q", ip, "203.0.113.42")
		}
	})

	t.Run("api error", func(t *testing.T) {
		c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		})
		_, err := c.MyIP(context.Background())
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

func TestCountHosts(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"total":42,"facets":{}}`)
		})
		result, err := c.CountHosts(context.Background(), "nginx")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.Total != 42 {
			t.Errorf("Total = %d, want 42", result.Total)
		}
	})

	t.Run("formats facets properly and parses numeric values", func(t *testing.T) {
		var gotFacets string
		c := newTestClientDNS(t, func(w http.ResponseWriter, r *http.Request) {
			gotFacets = r.URL.Query().Get("facets")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"total":100,"facets":{"country":[{"value":"PL","count":60}],"port":[{"value":443,"count":80}]}}`)
		})
		result, err := c.CountHosts(context.Background(), "nginx", "country:10", "port:5")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotFacets != "country:10,port:5" {
			t.Errorf("facets param = %q, want %q", gotFacets, "country:10,port:5")
		}
		if len(result.Facets["country"]) != 1 || result.Facets["country"][0].ValueString() != "PL" {
			t.Errorf("unexpected country facet: %+v", result.Facets["country"])
		}
		if len(result.Facets["port"]) != 1 || result.Facets["port"][0].ValueString() != "443" {
			t.Errorf("unexpected port facet: %+v", result.Facets["port"])
		}
	})

	t.Run("api error", func(t *testing.T) {
		c := newTestClientDNS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})
		_, err := c.CountHosts(context.Background(), "nginx")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}
