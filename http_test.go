package publicip

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestHTTPMethod_UsesSuppliedClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42"))
	}))
	t.Cleanup(srv.Close)

	calls := 0
	customClient := &http.Client{
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return srv.Client().Transport.RoundTrip(r)
		}),
	}

	m := NewHTTPWithClient(srv.URL, FormatPlainText, customClient, "fronted")
	ip, _, err := m.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if ip.String() != "203.0.113.42" {
		t.Errorf("ip = %s; want 203.0.113.42", ip)
	}
	if calls != 1 {
		t.Errorf("custom client called %d times; want 1", calls)
	}
	if name := m.Name(); name != "http[fronted]:"+srv.URL {
		t.Errorf("Name = %q; want labelled form", name)
	}
}

func TestHTTPMethod_DefaultClientWhenNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.7"))
	}))
	t.Cleanup(srv.Close)

	pkgCalls := 0
	originalTransport := httpClient.Transport
	httpClient.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		pkgCalls++
		return originalTransport.RoundTrip(r)
	})
	t.Cleanup(func() { httpClient.Transport = originalTransport })

	m := NewHTTP(srv.URL, FormatPlainText)
	ip, _, err := m.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if ip.String() != "198.51.100.7" {
		t.Errorf("ip = %s; want 198.51.100.7", ip)
	}
	if pkgCalls != 1 {
		t.Errorf("package httpClient called %d times; want 1 (fallback path not exercised)", pkgCalls)
	}
	if name := m.Name(); name != "http:"+srv.URL {
		t.Errorf("Name = %q; want unlabelled form", name)
	}
}

func TestHTTPMethod_NilClientWithLabelDropsLabel(t *testing.T) {
	m := NewHTTPWithClient("https://example.com", FormatPlainText, nil, "fronted")
	if name := m.Name(); name != "http:https://example.com" {
		t.Errorf("Name = %q; want unlabelled form when client is nil", name)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPMethod_CancelledDialDoesNotLeaveH2ConnOpen(t *testing.T) {
	accepted := make(chan struct{})
	closed := make(chan struct{})
	var acceptedOnce, closedOnce sync.Once
	var proto string

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			acceptedOnce.Do(func() { close(accepted) })
		case http.StateClosed:
			closedOnce.Do(func() {
				if tc, ok := c.(*tls.Conn); ok {
					proto = tc.ConnectionState().NegotiatedProtocol
				}
				close(closed)
			})
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr := newTransport(50 * time.Millisecond)
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tr.ForceAttemptHTTP2 = true
	dialing := make(chan struct{})
	release := make(chan struct{})
	var dialingOnce sync.Once
	tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
		dialingOnce.Do(func() { close(dialing) })
		<-release
		return (&net.Dialer{}).DialContext(context.Background(), network, addr)
	}

	original := httpClient.Transport
	httpClient.Transport = tr
	t.Cleanup(func() { httpClient.Transport = original })

	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, _, err := NewHTTP(srv.URL, FormatPlainText).Detect(ctx)
		errc <- err
	}()

	select {
	case <-dialing:
	case <-time.After(10 * time.Second):
		t.Fatal("request never started dialing")
	}
	cancel()
	if err := <-errc; err == nil {
		t.Fatal("Detect succeeded; want it to fail because its context was cancelled mid-dial")
	}

	close(release)
	select {
	case <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("server never accepted the connection")
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("server never saw the connection close after the request was cancelled mid-dial")
	}
	// HTTP/1 closes such a connection regardless of IdleConnTimeout.
	if proto != "h2" {
		t.Fatalf("negotiated protocol = %q; want h2", proto)
	}
}

func TestHTTPClient_SetsIdleConnTimeout(t *testing.T) {
	tr, ok := httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("httpClient.Transport is %T; want *http.Transport", httpClient.Transport)
	}
	if tr.IdleConnTimeout != idleConnTimeout || tr.IdleConnTimeout <= 0 {
		t.Errorf("IdleConnTimeout = %v; want %v", tr.IdleConnTimeout, idleConnTimeout)
	}
}
