package shodan_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

func handlerClient(t *testing.T, key string, handler http.HandlerFunc) *shodan.Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return shodan.NewClient(key, shodan.WithBaseURL(srv.URL))
}

// apiCalls invokes every client method that talks to the API.
func apiCalls(c *shodan.Client) map[string]func() error {
	ctx := context.Background()
	return map[string]func() error{
		"GetAPIInfo":       func() error { _, err := c.GetAPIInfo(ctx); return err },
		"SearchHosts":      func() error { _, err := c.SearchHosts(ctx, "q", 0); return err },
		"CountHosts":       func() error { _, err := c.CountHosts(ctx, "q"); return err },
		"GetHostByIP":      func() error { _, err := c.GetHostByIP(ctx, "1.2.3.4"); return err },
		"GetDomainAll":     func() error { _, err := c.GetDomainAll(ctx, "example.com", 0); return err },
		"ResolveHostnames": func() error { _, err := c.ResolveHostnames(ctx, "example.com"); return err },
		"ReverseIPs":       func() error { _, err := c.ReverseIPs(ctx, "1.2.3.4"); return err },
		"MyIP":             func() error { _, err := c.MyIP(ctx); return err },
		"RequestScan":      func() error { _, err := c.RequestScan(ctx, "1.2.3.4"); return err },
		"GetScanStatus":    func() error { _, err := c.GetScanStatus(ctx, "s1"); return err },
		"ListScans":        func() error { _, err := c.ListScans(ctx); return err },
		"ListAlerts":       func() error { _, err := c.ListAlerts(ctx); return err },
		"GetAlert":         func() error { _, err := c.GetAlert(ctx, "a1"); return err },
		"CreateAlert":      func() error { _, err := c.CreateAlert(ctx, "n", []string{"192.0.2.0/24"}, 0); return err },
		"DeleteAlert":      func() error { return c.DeleteAlert(ctx, "a1") },
	}
}

// Request URLs carry the API key, so no error may quote them.
func TestNetworkErrorsDoNotLeakAPIKey(t *testing.T) {
	const key = "SECRET-KEY-123"
	c := shodan.NewClient(key, shodan.WithBaseURL("http://127.0.0.1:1"))
	for name, call := range apiCalls(c) {
		err := call()
		if err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("%s: error = %v", name, err)
		}
		if !shodan.IsRetryableError(err) {
			t.Errorf("%s: a network failure should be retryable", name)
		}
	}
}

func TestEveryMethodReturnsTypedAPIError(t *testing.T) {
	c := handlerClient(t, "k", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"error":"Requires membership"}`)
	})
	for name, call := range apiCalls(c) {
		var apiErr *shodan.APIError
		if err := call(); !errors.As(err, &apiErr) || apiErr.Message != "Requires membership" {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestUnexpectedResponseShapeIsNotRetryable(t *testing.T) {
	for _, body := range []string{`<html>`, `{"total":"many"}`} {
		c := handlerClient(t, "k", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, body) })
		_, err := c.SearchHosts(context.Background(), "q", 1)
		if err == nil || shodan.IsRetryableError(err) {
			t.Errorf("%s: error = %v, want a permanent decode error", body, err)
		}
	}
}

func TestRetryAfterHeader(t *testing.T) {
	for header, check := range map[string]func(time.Duration) bool{
		"7": func(d time.Duration) bool { return d == 7*time.Second },
		time.Now().Add(time.Hour).UTC().Format(http.TimeFormat):  func(d time.Duration) bool { return d > 59*time.Minute },
		time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat): func(d time.Duration) bool { return d == 0 },
		"soon": func(d time.Duration) bool { return d == 0 },
		"-3":   func(d time.Duration) bool { return d == 0 },
		"":     func(d time.Duration) bool { return d == 0 },
	} {
		c := handlerClient(t, "k", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", header)
			w.WriteHeader(http.StatusTooManyRequests)
		})
		_, err := c.MyIP(context.Background())
		var apiErr *shodan.APIError
		if !errors.As(err, &apiErr) || !check(apiErr.RetryAfter) {
			t.Errorf("Retry-After %q: error = %v", header, err)
		}
	}
}

func TestEmptyIdentifiersMakeNoRequest(t *testing.T) {
	c := handlerClient(t, "k", func(http.ResponseWriter, *http.Request) { t.Error("request made") })
	ctx := context.Background()
	if _, err := c.GetAlert(ctx, " "); err == nil {
		t.Error("GetAlert: want error")
	}
	if err := c.DeleteAlert(ctx, ""); err == nil {
		t.Error("DeleteAlert: want error")
	}
	if _, err := c.GetScanStatus(ctx, " "); err == nil {
		t.Error("GetScanStatus: want error")
	}
	if _, err := c.RequestScan(ctx, " "); err == nil {
		t.Error("RequestScan: want error")
	}
	if _, err := c.CreateAlert(ctx, "", []string{"192.0.2.0/24"}, 0); err == nil {
		t.Error("CreateAlert without name: want error")
	}
	if _, err := c.CreateAlert(ctx, "n", []string{" "}, 0); err == nil {
		t.Error("CreateAlert without targets: want error")
	}
}
