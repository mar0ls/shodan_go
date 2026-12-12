package shodan_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	shodan "github.com/mar0ls/shodan_go/api"
)

// These fixtures mirror the response shapes documented by Shodan.

func shapeClient(t *testing.T, body string) *shodan.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return shodan.NewClient("k", shodan.WithBaseURL(srv.URL))
}

func TestSearchHostsDecodesBannerVulnsObject(t *testing.T) {
	c := shapeClient(t, `{"total":1,"matches":[{"ip_str":"1.2.3.4","vulns":{
		"CVE-2021-2":{"verified":false,"cvss":5.0,"references":[],"summary":"b"},
		"CVE-2019-1":{"verified":true,"cvss":9.8,"references":[],"summary":"a"}}}]}`)
	res, err := c.SearchHosts(context.Background(), "nginx", 1)
	if err != nil {
		t.Fatalf("SearchHosts() error = %v", err)
	}
	want := []string{"CVE-2019-1", "CVE-2021-2"}
	if got := []string(res.Matches[0].Vulns); !slices.Equal(got, want) {
		t.Fatalf("Vulns = %v, want %v", got, want)
	}
}

func TestGetHostByIPReadsTopLevelLocation(t *testing.T) {
	c := shapeClient(t, `{"ip_str":"8.8.8.8","country_code":"US","country_name":"United States",
		"city":"Mountain View","latitude":37.4,"longitude":-122.1,"vulns":["CVE-2019-1"],"ports":[53]}`)
	host, err := c.GetHostByIP(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatalf("GetHostByIP() error = %v", err)
	}
	loc := host.Location
	if loc.CountryName != "United States" || loc.CountryCode != "US" || loc.City == nil || *loc.City != "Mountain View" {
		t.Fatalf("Location = %+v, want top-level country and city", loc)
	}
}
