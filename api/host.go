package shodan

import (
	"context"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// HostLocation describes geographic metadata for a host.
type HostLocation struct {
	City         *string `json:"city"`
	RegionCode   *string `json:"region_code"`
	AreaCode     *int    `json:"area_code"`
	Longitude    float64 `json:"longitude"`
	CountryCode3 *string `json:"country_code3"`
	CountryName  string  `json:"country_name"`
	PostalCode   *string `json:"postal_code"`
	DMACode      *int    `json:"dma_code"`
	CountryCode  string  `json:"country_code"`
	Latitude     float64 `json:"latitude"`
}

// HostHTTP is a small subset of HTTP metadata returned by Shodan.
type HostHTTP struct {
	Title      *string        `json:"title"`
	Server     *string        `json:"server"`
	Host       string         `json:"host"`
	HTML       *string        `json:"html"`
	HTMLHash   *int64         `json:"html_hash"`
	Location   string         `json:"location"`
	Redirects  []any          `json:"redirects"`
	Components map[string]any `json:"components"`
}

// Meta stores scan metadata embedded under _shodan.
type Meta struct {
	ID      string `json:"id"`
	Module  string `json:"module"`
	Crawler string `json:"crawler"`
	Ptr     bool   `json:"ptr"`
}

// Host represents one service banner/record returned by search and lookup APIs.
type Host struct {
	IPString  string          `json:"ip_str"`
	IP        int64           `json:"ip"`
	Org       string          `json:"org"`
	ISP       string          `json:"isp"`
	ASN       string          `json:"asn"`
	OS        *string         `json:"os"`
	Product   string          `json:"product"`
	Version   string          `json:"version"`
	Transport string          `json:"transport"`
	Hash      int64           `json:"hash"`
	CPE       []string        `json:"cpe"`
	Tags      []string        `json:"tags,omitempty"`
	Vulns     VulnSet         `json:"vulns,omitempty"`
	Timestamp string          `json:"timestamp"`
	Hostnames []string        `json:"hostnames"`
	Domains   []string        `json:"domains"`
	Location  HostLocation    `json:"location"`
	HTTP      *HostHTTP       `json:"http"`
	Shodan    *Meta           `json:"_shodan"`
	Data      json.RawMessage `json:"data"`  // string in search, array in host lookup
	Port      int             `json:"port"`  // single port in search results
	Ports     []int           `json:"ports"` // all open ports in host lookup
}

// VulnSet holds the vulnerabilities of a host, keyed by ID. Search banners return
// an object with details such as "cvss" and "verified", which are kept verbatim;
// host lookups return an array of IDs, so their details are nil.
type VulnSet map[string]json.RawMessage

// IDs returns the vulnerability IDs in sorted order.
func (v VulnSet) IDs() []string {
	return slices.Sorted(maps.Keys(v))
}

// UnmarshalJSON accepts either an array of IDs or an object keyed by ID.
func (v *VulnSet) UnmarshalJSON(data []byte) error {
	var ids []string
	if err := json.Unmarshal(data, &ids); err == nil {
		set := make(VulnSet, len(ids))
		for _, id := range ids {
			set[id] = nil
		}
		*v = set
		return nil
	}
	var byID map[string]json.RawMessage
	if err := json.Unmarshal(data, &byID); err != nil {
		return err
	}
	*v = byID
	return nil
}

// MarshalJSON writes the shape Shodan sent: an object when details are present,
// otherwise an array of IDs.
func (v VulnSet) MarshalJSON() ([]byte, error) {
	for _, details := range v {
		if details != nil {
			return json.Marshal(map[string]json.RawMessage(v))
		}
	}
	return json.Marshal(v.IDs())
}

// HostOptions configures optional query parameters for host lookups.
type HostOptions struct {
	History bool
	Minify  bool
}

// FacetCount represents one bucket in aggregated facet results.
type FacetCount struct {
	Value any `json:"value"`
	Count int `json:"count"`
}

// ValueString returns the facet bucket value formatted as a string.
func (f FacetCount) ValueString() string {
	switch v := f.Value.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

// SearchResult is the paginated response returned by host search.
type SearchResult struct {
	Matches []Host                  `json:"matches"`
	Total   int                     `json:"total"`
	Facets  map[string][]FacetCount `json:"facets,omitempty"`
}

// SearchHosts runs /shodan/host/search with query, page number, and optional facets
// (e.g. "country:10", "port:5").
func (s *Client) SearchHosts(ctx context.Context, query string, page int, facets ...string) (*SearchResult, error) {
	if page < 1 {
		page = 1
	}
	v := url.Values{}
	v.Set("query", query)
	v.Set("page", strconv.Itoa(page))
	if joined := joinFacets(facets); joined != "" {
		v.Set("facets", joined)
	}

	var ret SearchResult
	if err := s.doJSON(ctx, "SearchHosts", "/shodan/host/search", v, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}

// GetHostByIP fetches detailed host information for a specific IP.
func (s *Client) GetHostByIP(ctx context.Context, ip string) (*Host, error) {
	return s.GetHostByIPWithOptions(ctx, ip, HostOptions{})
}

// GetHostByIPWithOptions fetches host information for a specific IP with optional
// history and minify query parameters.
func (s *Client) GetHostByIPWithOptions(ctx context.Context, ip string, opts HostOptions) (*Host, error) {
	v := url.Values{}
	if opts.History {
		v.Set("history", "true")
	}
	if opts.Minify {
		v.Set("minify", "true")
	}

	// Unlike search banners, host lookups return geo fields at the top level.
	var ret struct {
		Host
		HostLocation
	}
	if err := s.doJSON(ctx, "GetHostByIP "+ip, "/shodan/host/"+url.PathEscape(ip), v, &ret); err != nil {
		return nil, err
	}
	if ret.Location == (HostLocation{}) {
		ret.Location = ret.HostLocation
	}
	return &ret.Host, nil
}

// CountResult holds the total number of results for a search query.
type CountResult struct {
	Total  int                     `json:"total"`
	Facets map[string][]FacetCount `json:"facets,omitempty"`
}

// CountHosts returns the number of results for a query without consuming query credits.
// Optionally accepts facet specifications (e.g. "country", "country:10", "port:5")
// to include aggregations.
func (s *Client) CountHosts(ctx context.Context, query string, facets ...string) (*CountResult, error) {
	v := url.Values{}
	v.Set("query", query)
	if joined := joinFacets(facets); joined != "" {
		v.Set("facets", joined)
	}

	var ret CountResult
	if err := s.doJSON(ctx, "CountHosts", "/shodan/host/count", v, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}

// joinFacets normalizes facet specifications (e.g. "country", "org:10") into a
// comma-separated Shodan facets query parameter.
func joinFacets(facets []string) string {
	cleaned := make([]string, 0, len(facets))
	for _, raw := range facets {
		for _, part := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				cleaned = append(cleaned, trimmed)
			}
		}
	}
	return strings.Join(cleaned, ",")
}
