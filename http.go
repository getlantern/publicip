package publicip

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Shared HTTP client — no keep-alive (saves sockets on Android),
// short TLS handshake timeout, small response limit.
var httpClient = &http.Client{Transport: newTransport(idleConnTimeout)}

// idleConnTimeout bounds how long an HTTP/2 connection that never carried a
// request (its request was cancelled while dialing) stays open;
// DisableKeepAlives does not close those.
const idleConnTimeout = 5 * time.Second

func newTransport(idleTimeout time.Duration) *http.Transport {
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 4 * time.Second,
		MaxIdleConns:        0,
		IdleConnTimeout:     idleTimeout,
	}
}

// ResponseFormat specifies how to parse the HTTP response.
type ResponseFormat int

const (
	FormatPlainText  ResponseFormat = iota // response body is just the IP
	FormatIPInfoJSON                       // ipinfo.io-style JSON: {"ip":"...","country":"...","org":"..."}
)

type httpMethod struct {
	url    string
	format ResponseFormat
	// client overrides the package-default httpClient. nil = use the
	// shared direct client. Set via NewHTTPWithClient when the caller
	// wants to route detection through a domain-fronted (or otherwise
	// custom) transport to survive endpoint-level blocking.
	client *http.Client
	// label is appended to Name() so multiple methods using the same
	// URL through different clients show distinct sources in
	// consensus results.
	label string
}

// NewHTTP creates an HTTP-based IP detection method using the package's
// direct HTTP client. Suitable for unrestricted networks where the
// detection endpoint is directly reachable.
func NewHTTP(url string, format ResponseFormat) Method {
	return &httpMethod{url: url, format: format}
}

// NewHTTPWithClient creates an HTTP-based IP detection method that uses
// the supplied *http.Client for the request. Intended for callers that
// want detection to ride a non-default transport — for example,
// radiance's kindling-fronted client routes through a CDN so the
// request survives endpoint blocking. Whether the response IP equals
// the user's real IP depends on the supplied transport: CDN-fronting
// preserves it (the CDN forwards the original connection), while
// transports that egress from a different host (HTTP proxies, VPNs,
// SOCKS) will report the egress IP instead. The caller chooses
// transport, the caller owns the IP semantics.
//
// The caller also owns the connection lifetime of client: requests cancelled
// while dialing can leave HTTP/2 connections open unless its transport sets
// IdleConnTimeout.
//
// label distinguishes this method from a direct one targeting the same
// URL in consensus output (e.g. "fronted"). label is ignored when
// client is nil so Name() doesn't lie about which transport ran.
func NewHTTPWithClient(url string, format ResponseFormat, client *http.Client, label string) Method {
	if client == nil {
		label = ""
	}
	return &httpMethod{url: url, format: format, client: client, label: label}
}

func (h *httpMethod) Name() string {
	if h.label != "" {
		return "http[" + h.label + "]:" + h.url
	}
	return "http:" + h.url
}

func (h *httpMethod) Detect(ctx context.Context) (net.IP, *GeoInfo, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", h.url, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "publicip/1.0")

	c := h.client
	if c == nil {
		c = httpClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("http %s: %w", h.url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("http %s: status %d", h.url, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, nil, fmt.Errorf("http %s: read: %w", h.url, err)
	}

	switch h.format {
	case FormatPlainText:
		ipStr := strings.TrimSpace(string(body))
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, nil, fmt.Errorf("http %s: invalid IP %q", h.url, ipStr)
		}
		return ip, nil, nil

	case FormatIPInfoJSON:
		return parseIPInfoJSON(body, h.url)

	default:
		return nil, nil, fmt.Errorf("http %s: unknown format", h.url)
	}
}

func parseIPInfoJSON(body []byte, url string) (net.IP, *GeoInfo, error) {
	var resp struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
		City    string `json:"city"`
		Org     string `json:"org"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, nil, fmt.Errorf("http %s: json: %w", url, err)
	}
	ip := net.ParseIP(resp.IP)
	if ip == nil {
		return nil, nil, fmt.Errorf("http %s: invalid IP %q", url, resp.IP)
	}
	var geo *GeoInfo
	if resp.Country != "" || resp.City != "" || resp.Org != "" {
		geo = &GeoInfo{
			Country: resp.Country,
			City:    resp.City,
			Org:     resp.Org,
		}
	}
	return ip, geo, nil
}
