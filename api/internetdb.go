package shodan

import (
	"context"
	"net/http"
	"net/url"
)

// InternetDBHost contains fast host enrichment data from Shodan InternetDB.
// InternetDB does not require an API key or query credits.
type InternetDBHost struct {
	IP        string   `json:"ip"`
	Ports     []int    `json:"ports"`
	CPEs      []string `json:"cpes"`
	Hostnames []string `json:"hostnames"`
	Tags      []string `json:"tags"`
	Vulns     []string `json:"vulns"`
}

// GetInternetDB queries Shodan InternetDB for open ports, CPEs, hostnames, tags,
// and known CVEs for an IP address without requiring an API key or credits.
func (s *Client) GetInternetDB(ctx context.Context, ip string) (*InternetDBHost, error) {
	rawURL := s.internetDBURL + "/" + url.PathEscape(ip)
	var ret InternetDBHost
	if err := s.doRequestJSON(ctx, http.MethodGet, "GetInternetDB "+ip, rawURL, "", nil, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}
