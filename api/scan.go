package shodan

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// ScanSubmitResult is returned by POST /shodan/scan when submitting an on-demand scan.
type ScanSubmitResult struct {
	ID          string `json:"id"`
	Count       int    `json:"count"`
	CreditsLeft int    `json:"credits_left"`
}

// ScanStatus describes the progress and metadata of an on-demand scan.
type ScanStatus struct {
	ID      string `json:"id"`
	Count   int    `json:"count,omitempty"`
	Size    int    `json:"size,omitempty"`
	Status  string `json:"status"`
	Created string `json:"created"`
}

// ScanListResult contains previously submitted on-demand scans.
type ScanListResult struct {
	Total   int          `json:"total"`
	Matches []ScanStatus `json:"matches"`
}

// RequestScan submits one or more IPs or CIDR ranges for on-demand scanning.
// Consumes scan credits according to the number of IPs submitted.
func (s *Client) RequestScan(ctx context.Context, ips ...string) (*ScanSubmitResult, error) {
	cleaned := make([]string, 0, len(ips))
	for _, raw := range ips {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		return nil, fmt.Errorf("RequestScan: at least one IP or CIDR is required")
	}

	form := url.Values{}
	form.Set("ips", strings.Join(cleaned, ","))

	var ret ScanSubmitResult
	if err := s.doPostFormJSON(ctx, "RequestScan", "/shodan/scan", form, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}

// GetScanStatus returns the current status of a previously submitted on-demand scan.
func (s *Client) GetScanStatus(ctx context.Context, id string) (*ScanStatus, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("GetScanStatus: scan ID is required")
	}
	var ret ScanStatus
	if err := s.doJSON(ctx, "GetScanStatus "+id, "/shodan/scan/"+url.PathEscape(id), nil, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}

// ListScans returns the list of on-demand scans previously submitted by the account.
func (s *Client) ListScans(ctx context.Context) (*ScanListResult, error) {
	var ret ScanListResult
	if err := s.doJSON(ctx, "ListScans", "/shodan/scans", nil, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}
