package shodan_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	shodan "github.com/mar0ls/shodan_go/api"
)

func TestGetInternetDB(t *testing.T) {
	t.Run("success without api key", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/1.1.1.1" {
				t.Errorf("unexpected path: %s", r.URL.Path)
			}
			if r.URL.Query().Get("key") != "" {
				t.Errorf("InternetDB should not send key param, got %q", r.URL.Query().Get("key"))
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"ip":"1.1.1.1","ports":[53,80,443],"cpes":["cpe:/a:cloudflare:dns"],"hostnames":["one.one.one.one"],"tags":["cdn"],"vulns":["CVE-2024-0001"]}`)
		}))
		defer ts.Close()

		c := shodan.NewClient("", shodan.WithInternetDBURL(ts.URL))
		host, err := c.GetInternetDB(context.Background(), "1.1.1.1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if host.IP != "1.1.1.1" || len(host.Ports) != 3 || len(host.Vulns) != 1 {
			t.Errorf("unexpected InternetDBHost: %+v", host)
		}
	})

	t.Run("404 parses detail field", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"detail":"No information available"}`)
		}))
		defer ts.Close()

		c := shodan.NewClient("", shodan.WithInternetDBURL(ts.URL))
		_, err := c.GetInternetDB(context.Background(), "192.0.2.1")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var apiErr *shodan.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *shodan.APIError, got %T", err)
		}
		if apiErr.StatusCode != http.StatusNotFound || apiErr.Message != "No information available" {
			t.Errorf("unexpected APIError: %+v", apiErr)
		}
	})
}

func TestScansAPI(t *testing.T) {
	t.Run("RequestScan posts form-encoded IPs", func(t *testing.T) {
		var gotMethod, gotCT, gotIPs string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotCT = r.Header.Get("Content-Type")
			rawBody, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(rawBody))
			gotIPs = vals.Get("ips")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"id":"scan-123","count":2,"credits_left":98}`)
		}))
		defer ts.Close()

		c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
		res, err := c.RequestScan(context.Background(), "8.8.8.8", "1.1.1.1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotMethod != http.MethodPost || gotCT != "application/x-www-form-urlencoded" || gotIPs != "8.8.8.8,1.1.1.1" {
			t.Errorf("unexpected request: method=%q ct=%q ips=%q", gotMethod, gotCT, gotIPs)
		}
		if res.ID != "scan-123" || res.Count != 2 || res.CreditsLeft != 98 {
			t.Errorf("unexpected ScanSubmitResult: %+v", res)
		}
	})

	t.Run("RequestScan empty input returns error", func(t *testing.T) {
		c := shodan.NewClient("test-key")
		if _, err := c.RequestScan(context.Background()); err == nil {
			t.Fatal("expected error for empty ips, got nil")
		}
	})

	t.Run("GetScanStatus fetches scan by ID", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/shodan/scan/scan-123" {
				t.Errorf("unexpected path: %s", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"id":"scan-123","count":2,"status":"DONE","created":"2026-01-01T00:00:00"}`)
		}))
		defer ts.Close()

		c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
		st, err := c.GetScanStatus(context.Background(), "scan-123")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if st.ID != "scan-123" || st.Status != "DONE" {
			t.Errorf("unexpected ScanStatus: %+v", st)
		}
		if _, err := c.GetScanStatus(context.Background(), " "); err == nil {
			t.Error("expected error for empty scan ID")
		}
	})

	t.Run("ListScans returns scan history", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/shodan/scans" {
				t.Errorf("unexpected path: %s", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"total":1,"matches":[{"id":"scan-1","status":"DONE","size":4,"created":"2026-01-01"}]}`)
		}))
		defer ts.Close()

		c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))
		list, err := c.ListScans(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if list.Total != 1 || len(list.Matches) != 1 || list.Matches[0].ID != "scan-1" {
			t.Errorf("unexpected ScanListResult: %+v", list)
		}
	})
}

func TestAlertsAPI(t *testing.T) {
	t.Run("ListAlerts, GetAlert, CreateAlert, DeleteAlert", func(t *testing.T) {
		var createdReq shodan.CreateAlertRequest
		var deletedPath string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/shodan/alert/info":
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprint(w, `[{"id":"a1","name":"Prod","size":256,"filters":{"ip":["198.20.69.0/24"]}}]`)
			case r.Method == http.MethodGet && r.URL.Path == "/shodan/alert/a1/info":
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprint(w, `{"id":"a1","name":"Prod","size":256,"filters":{"ip":["198.20.69.0/24"]}}`)
			case r.Method == http.MethodPost && r.URL.Path == "/shodan/alert":
				if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
					t.Errorf("expected json content-type, got %q", r.Header.Get("Content-Type"))
				}
				_ = json.NewDecoder(r.Body).Decode(&createdReq)
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprint(w, `{"id":"a2","name":"Edge","size":1,"filters":{"ip":["8.8.8.8"]}}`)
			case r.Method == http.MethodDelete && r.URL.Path == "/shodan/alert/a2":
				deletedPath = r.URL.Path
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprint(w, `{}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer ts.Close()

		c := shodan.NewClient("test-key", shodan.WithBaseURL(ts.URL))

		alerts, err := c.ListAlerts(context.Background())
		if err != nil || len(alerts) != 1 || alerts[0].ID != "a1" {
			t.Fatalf("ListAlerts() = %+v, err=%v", alerts, err)
		}

		alert, err := c.GetAlert(context.Background(), "a1")
		if err != nil || alert.Name != "Prod" {
			t.Fatalf("GetAlert() = %+v, err=%v", alert, err)
		}

		created, err := c.CreateAlert(context.Background(), "Edge", []string{"8.8.8.8"}, 3600)
		if err != nil || created.ID != "a2" {
			t.Fatalf("CreateAlert() = %+v, err=%v", created, err)
		}
		if createdReq.Name != "Edge" || len(createdReq.Filters.IP) != 1 || createdReq.Expires != 3600 {
			t.Errorf("unexpected CreateAlert payload: %+v", createdReq)
		}

		if err := c.DeleteAlert(context.Background(), "a2"); err != nil {
			t.Fatalf("DeleteAlert() error: %v", err)
		}
		if deletedPath != "/shodan/alert/a2" {
			t.Errorf("expected DELETE /shodan/alert/a2, got %q", deletedPath)
		}

		// Validation errors
		if _, err := c.GetAlert(context.Background(), ""); err == nil {
			t.Error("expected error for empty alert ID")
		}
		if _, err := c.CreateAlert(context.Background(), "", []string{"8.8.8.8"}, 0); err == nil {
			t.Error("expected error for empty alert name")
		}
		if _, err := c.CreateAlert(context.Background(), "Name", nil, 0); err == nil {
			t.Error("expected error for empty alert IPs")
		}
		if err := c.DeleteAlert(context.Background(), ""); err == nil {
			t.Error("expected error for empty delete alert ID")
		}
	})
}
