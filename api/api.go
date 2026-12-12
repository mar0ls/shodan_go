// Package shodan provides a small client for the Shodan API.
package shodan

import "context"

// APIInfo contains account credits and plan capabilities.
type APIInfo struct {
	QueryCredits int    `json:"query_credits"`
	ScanCredits  int    `json:"scan_credits"`
	Telnet       bool   `json:"telnet"`
	Plan         string `json:"plan"`
	HTTPS        bool   `json:"https"`
	Unlocked     bool   `json:"unlocked"`
}

// GetAPIInfo returns account limits and subscription-related fields.
func (s *Client) GetAPIInfo(ctx context.Context) (*APIInfo, error) {
	var ret APIInfo
	if err := s.doJSON(ctx, "GetAPIInfo", "/api-info", nil, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}
