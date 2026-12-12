package shodan

import (
	"bytes"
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

const (
	// BaseURL is the default Shodan API endpoint.
	BaseURL = "https://api.shodan.io"
	// InternetDBBaseURL is the default Shodan InternetDB endpoint (no API key required).
	InternetDBBaseURL = "https://internetdb.shodan.io"
)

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
	// A response that does not match the expected shape will not change on retry.
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	return !errors.As(err, &syntaxErr) && !errors.As(err, &typeErr)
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

// WithInternetDBURL overrides the default InternetDB base URL. Primarily used in tests.
func WithInternetDBURL(baseURL string) Option {
	return func(c *Client) {
		if baseURL != "" {
			c.internetDBURL = strings.TrimRight(baseURL, "/")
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
	apiKey        string
	baseURL       string
	internetDBURL string
	userAgent     string
	httpClient    *http.Client
}

// NewClient returns a Client with a 30 s HTTP timeout.
func NewClient(apiKey string, opts ...Option) *Client {
	c := &Client{
		apiKey:        apiKey,
		baseURL:       BaseURL,
		internetDBURL: InternetDBBaseURL,
		userAgent:     defaultUserAgent,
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

// buildAPIURL builds an authenticated Shodan API URL with key query parameter.
func (s *Client) buildAPIURL(path string, query url.Values) string {
	v := url.Values{}
	for k, vals := range query {
		v[k] = append([]string(nil), vals...)
	}
	v.Set("key", s.apiKey)
	return s.baseURL + path + "?" + v.Encode()
}

// doJSON performs a GET request to the Shodan API and decodes the JSON response into dst.
func (s *Client) doJSON(ctx context.Context, op, path string, query url.Values, dst any) error {
	return s.doRequestJSON(ctx, http.MethodGet, op, s.buildAPIURL(path, query), "", nil, dst)
}

// doPostFormJSON submits an application/x-www-form-urlencoded POST request to the Shodan API.
func (s *Client) doPostFormJSON(ctx context.Context, op, path string, form url.Values, dst any) error {
	encoded := form.Encode()
	return s.doRequestJSON(
		ctx,
		http.MethodPost,
		op,
		s.buildAPIURL(path, nil),
		"application/x-www-form-urlencoded",
		strings.NewReader(encoded),
		dst,
	)
}

// doPostJSON submits an application/json POST request to the Shodan API.
func (s *Client) doPostJSON(ctx context.Context, op, path string, payload, dst any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%s: encode request: %w", op, err)
	}
	return s.doRequestJSON(
		ctx,
		http.MethodPost,
		op,
		s.buildAPIURL(path, nil),
		"application/json",
		bytes.NewReader(data),
		dst,
	)
}

// doDelete performs a DELETE request to the Shodan API.
func (s *Client) doDelete(ctx context.Context, op, path string) error {
	return s.doRequestJSON(ctx, http.MethodDelete, op, s.buildAPIURL(path, nil), "", nil, nil)
}

// doRequestJSON executes an HTTP request, normalizes Shodan API errors, and optionally decodes JSON.
func (s *Client) doRequestJSON(ctx context.Context, method, op, rawURL, contentType string, body io.Reader, dst any) error {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return fmt.Errorf("%s: build request: %w", op, sanitizeErr(err))
	}
	if s.userAgent != "" {
		req.Header.Set("User-Agent", s.userAgent)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	res, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", op, sanitizeErr(err))
	}
	defer func() {
		_ = res.Body.Close()
	}()

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		bodyBytes, _ := io.ReadAll(io.LimitReader(res.Body, maxErrorBodyBytes))
		var errPayload struct {
			Error  string `json:"error"`
			Detail string `json:"detail"`
		}
		msg := ""
		if json.Unmarshal(bodyBytes, &errPayload) == nil {
			if trimmed := strings.TrimSpace(errPayload.Error); trimmed != "" {
				msg = trimmed
			} else if trimmed := strings.TrimSpace(errPayload.Detail); trimmed != "" {
				msg = trimmed
			}
		}
		apiErr := &APIError{
			StatusCode: res.StatusCode,
			Status:     res.Status,
			Message:    msg,
			RetryAfter: parseRetryAfter(res.Header.Get("Retry-After")),
		}
		return fmt.Errorf("%s: %w", op, apiErr)
	}

	if dst == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxErrorBodyBytes))
		return nil
	}
	if err := json.NewDecoder(res.Body).Decode(dst); err != nil {
		return fmt.Errorf("%s: decode response: %w", op, err)
	}
	return nil
}
