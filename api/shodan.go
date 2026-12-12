package shodan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// BaseURL is the default Shodan API endpoint.
const BaseURL = "https://api.shodan.io"

const (
	defaultTimeout    = 30 * time.Second
	defaultUserAgent  = "shodan-go"
	maxErrorBodyBytes = 64 * 1024
)

// APIError represents an HTTP error returned by the Shodan API.
type APIError struct {
	StatusCode int
	Status     string
	Message    string
	RetryAfter time.Duration
}

// Error formats the HTTP status and optional Shodan error message.
func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("shodan API error: %s: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("shodan API error: %s", e.Status)
}

// IsRetryable reports whether the error represents a transient HTTP condition
// (429 Too Many Requests or 5xx server error).
func (e *APIError) IsRetryable() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= http.StatusInternalServerError
}

// IsRetryableError reports whether an error returned by Client methods is transient
// and worth retrying (429/5xx API errors or network failures when the context is still active).
func IsRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.IsRetryable()
	}
	return true
}

// Option configures a Client.
type Option func(*Client)

// WithBaseURL overrides the default API base URL. Primarily used in tests.
func WithBaseURL(baseURL string) Option {
	return func(c *Client) {
		if baseURL != "" {
			c.baseURL = strings.TrimRight(baseURL, "/")
		}
	}
}

// WithHTTPClient overrides the underlying *http.Client used for API requests.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout configures the HTTP client timeout for API requests.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.httpClient.Timeout = d
		}
	}
}

// WithUserAgent sets the User-Agent header sent with every API request.
func WithUserAgent(ua string) Option {
	return func(c *Client) {
		c.userAgent = ua
	}
}

// Client holds API key and shared HTTP client config.
type Client struct {
	apiKey     string
	baseURL    string
	userAgent  string
	httpClient *http.Client
}

// NewClient returns a Client with a 30 s HTTP timeout.
func NewClient(apiKey string, opts ...Option) *Client {
	c := &Client{
		apiKey:    apiKey,
		baseURL:   BaseURL,
		userAgent: defaultUserAgent,
		httpClient: &http.Client{
			Timeout: defaultTimeout,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// sanitizeErr strips the URL (which may contain the API key) from net/http URL errors.
func sanitizeErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// parseRetryAfter parses an HTTP Retry-After header (seconds or HTTP-date).
func parseRetryAfter(val string) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(val); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// doJSON performs a GET request to the Shodan API and decodes the JSON response into dst.
func (s *Client) doJSON(ctx context.Context, op, path string, query url.Values, dst any) error {
	v := url.Values{}
	for k, vals := range query {
		v[k] = append([]string(nil), vals...)
	}
	v.Set("key", s.apiKey)

	rawURL := s.baseURL + path + "?" + v.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("%s: build request: %w", op, sanitizeErr(err))
	}
	if s.userAgent != "" {
		req.Header.Set("User-Agent", s.userAgent)
	}

	res, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", op, sanitizeErr(err))
	}
	defer func() {
		_ = res.Body.Close()
	}()

	if res.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(io.LimitReader(res.Body, maxErrorBodyBytes))
		var errPayload struct {
			Error string `json:"error"`
		}
		msg := ""
		if json.Unmarshal(bodyBytes, &errPayload) == nil && strings.TrimSpace(errPayload.Error) != "" {
			msg = strings.TrimSpace(errPayload.Error)
		}
		apiErr := &APIError{
			StatusCode: res.StatusCode,
			Status:     res.Status,
			Message:    msg,
			RetryAfter: parseRetryAfter(res.Header.Get("Retry-After")),
		}
		return fmt.Errorf("%s: %w", op, apiErr)
	}

	if err := json.NewDecoder(res.Body).Decode(dst); err != nil {
		return fmt.Errorf("%s: decode response: %w", op, err)
	}
	return nil
}
