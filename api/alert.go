package shodan

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// AlertFilters specifies the IP addresses or CIDR ranges monitored by a network alert.
type AlertFilters struct {
	IP []string `json:"ip"`
}

// Alert represents a Shodan network monitoring alert.
type Alert struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Created  string         `json:"created"`
	Expires  int            `json:"expires"`
	Expired  bool           `json:"expired"`
	Size     int            `json:"size"`
	Filters  AlertFilters   `json:"filters"`
	Triggers map[string]any `json:"triggers,omitempty"`
}

// CreateAlertRequest is the JSON payload sent to POST /shodan/alert.
type CreateAlertRequest struct {
	Name    string       `json:"name"`
	Filters AlertFilters `json:"filters"`
	Expires int          `json:"expires,omitempty"`
}

// ListAlerts returns all active network alerts configured on the account.
func (s *Client) ListAlerts(ctx context.Context) ([]Alert, error) {
	var ret []Alert
	if err := s.doJSON(ctx, "ListAlerts", "/shodan/alert/info", nil, &ret); err != nil {
		return nil, err
	}
	return ret, nil
}

// GetAlert fetches details for a single network alert by ID.
func (s *Client) GetAlert(ctx context.Context, id string) (*Alert, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("GetAlert: alert ID is required")
	}
	var ret Alert
	if err := s.doJSON(ctx, "GetAlert "+id, "/shodan/alert/"+url.PathEscape(id)+"/info", nil, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}

// CreateAlert creates a new network monitoring alert for the given IPs or CIDR ranges.
func (s *Client) CreateAlert(ctx context.Context, name string, ips []string, expires int) (*Alert, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("CreateAlert: alert name is required")
	}
	cleaned := make([]string, 0, len(ips))
	for _, raw := range ips {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		return nil, fmt.Errorf("CreateAlert: at least one IP or CIDR is required")
	}

	req := CreateAlertRequest{
		Name:    name,
		Filters: AlertFilters{IP: cleaned},
		Expires: expires,
	}
	var ret Alert
	if err := s.doPostJSON(ctx, "CreateAlert", "/shodan/alert", req, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}

// DeleteAlert removes an existing network monitoring alert by ID.
func (s *Client) DeleteAlert(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("DeleteAlert: alert ID is required")
	}
	return s.doDelete(ctx, "DeleteAlert "+id, "/shodan/alert/"+url.PathEscape(id))
}
