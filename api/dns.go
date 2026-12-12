package shodan

import (
	"context"
	"net/url"
	"strconv"
	"strings"
)

// maxDNSBatchSize caps the number of hostnames or IPs per /dns/resolve or /dns/reverse request.
const maxDNSBatchSize = 100

// DomainInfo contains DNS records and subdomains for a domain.
type DomainInfo struct {
	Domain     string      `json:"domain"`
	Tags       []string    `json:"tags"`
	Data       []DNSRecord `json:"data"`
	Subdomains []string    `json:"subdomains"`
	More       bool        `json:"more"`
}

// DNSRecord is a single DNS entry returned by the domain lookup endpoint.
type DNSRecord struct {
	Subdomain string `json:"subdomain"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	LastSeen  string `json:"last_seen"`
}

// GetDomain looks up the first page of subdomains and DNS records for a domain.
// Requires a paid Shodan API plan; free keys return 403.
func (s *Client) GetDomain(ctx context.Context, domain string) (*DomainInfo, error) {
	return s.GetDomainPage(ctx, domain, 1)
}

// GetDomainPage fetches a specific page (1-based) of DNS records for a domain.
func (s *Client) GetDomainPage(ctx context.Context, domain string, page int) (*DomainInfo, error) {
	v := url.Values{}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}

	var ret DomainInfo
	if err := s.doJSON(ctx, "GetDomain "+domain, "/dns/domain/"+url.PathEscape(domain), v, &ret); err != nil {
		return nil, err
	}
	return &ret, nil
}

// GetDomainAll fetches paginated DNS records for a domain until DomainInfo.More is false
// or maxPages is reached (maxPages <= 0 fetches all available pages).
func (s *Client) GetDomainAll(ctx context.Context, domain string, maxPages int) (*DomainInfo, error) {
	first, err := s.GetDomainPage(ctx, domain, 1)
	if err != nil {
		return nil, err
	}

	seenSub := make(map[string]struct{}, len(first.Subdomains))
	for _, sub := range first.Subdomains {
		seenSub[sub] = struct{}{}
	}
	seenTag := make(map[string]struct{}, len(first.Tags))
	for _, tag := range first.Tags {
		seenTag[tag] = struct{}{}
	}

	page := 1
	for first.More && (maxPages <= 0 || page < maxPages) {
		page++
		next, err := s.GetDomainPage(ctx, domain, page)
		if err != nil {
			return nil, err
		}
		first.Data = append(first.Data, next.Data...)
		for _, sub := range next.Subdomains {
			if _, ok := seenSub[sub]; !ok {
				seenSub[sub] = struct{}{}
				first.Subdomains = append(first.Subdomains, sub)
			}
		}
		for _, tag := range next.Tags {
			if _, ok := seenTag[tag]; !ok {
				seenTag[tag] = struct{}{}
				first.Tags = append(first.Tags, tag)
			}
		}
		first.More = next.More
		if len(next.Data) == 0 {
			break
		}
	}

	return first, nil
}

// ResolveHostnames resolves one or more hostnames to IP addresses, automatically
// batching requests into chunks of up to 100 hostnames.
// Returns a map of hostname -> IP string.
func (s *Client) ResolveHostnames(ctx context.Context, hostnames ...string) (map[string]string, error) {
	merged := make(map[string]string, len(hostnames))
	for start := 0; start < len(hostnames); start += maxDNSBatchSize {
		end := min(start+maxDNSBatchSize, len(hostnames))
		v := url.Values{}
		v.Set("hostnames", strings.Join(hostnames[start:end], ","))

		var chunk map[string]string
		if err := s.doJSON(ctx, "ResolveHostnames", "/dns/resolve", v, &chunk); err != nil {
			return nil, err
		}
		for k, val := range chunk {
			merged[k] = val
		}
	}
	return merged, nil
}

// ReverseIPs performs reverse DNS lookup for one or more IP addresses, automatically
// batching requests into chunks of up to 100 IPs.
// Returns a map of IP -> list of hostnames.
func (s *Client) ReverseIPs(ctx context.Context, ips ...string) (map[string][]string, error) {
	merged := make(map[string][]string, len(ips))
	for start := 0; start < len(ips); start += maxDNSBatchSize {
		end := min(start+maxDNSBatchSize, len(ips))
		v := url.Values{}
		v.Set("ips", strings.Join(ips[start:end], ","))

		var chunk map[string][]string
		if err := s.doJSON(ctx, "ReverseIPs", "/dns/reverse", v, &chunk); err != nil {
			return nil, err
		}
		for k, val := range chunk {
			merged[k] = val
		}
	}
	return merged, nil
}

// MyIP returns the public IP address of the caller as seen by Shodan.
func (s *Client) MyIP(ctx context.Context) (string, error) {
	var ip string
	if err := s.doJSON(ctx, "MyIP", "/tools/myip", nil, &ip); err != nil {
		return "", err
	}
	return ip, nil
}
