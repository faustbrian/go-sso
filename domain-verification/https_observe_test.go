package domainverification

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	sso "github.com/faustbrian/go-sso"
	"github.com/miekg/dns"
)

func httpsObserveEngine(t *testing.T, f *httpsFixture, concurrent int) *Engine {
	t.Helper()
	fetcher, err := NewHTTPSFetcher(f.config)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := NewProfile(ProfileConfig{Clock: clock.System{}, MaximumDuration: time.Second, ObservationTTL: 10 * time.Minute, MaxConcurrent: concurrent})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewHTTPSEngine(profile, fetcher)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func publish(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
	}
}

// The HTTPS engine observes the exact well-known publication: the issued
// digest matches, anything else mismatches, and the observation is bounded by
// the profile TTL from its start, with an HTTPS source.
func TestHTTPSEngineObservesWellKnownPublication(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		class sso.DomainObservationClass
	}{
		{"match", "golib-sso=" + observeDigest, sso.DomainObservedMatch},
		{"mismatch", "golib-sso=" + strings.Repeat("0", 64), sso.DomainObservedMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHTTPSFixture(t, publish(tc.body))
			got, err := httpsObserveEngine(t, f, 1).Observe(t.Context(), observeRequest(t, sso.DomainProofHTTPS))
			if err != nil || got.Classification() != tc.class || got.Source() != sso.DomainSourceHTTPS {
				t.Fatal("unexpected HTTPS observation", got.Classification(), got.Source(), err)
			}
			if window := got.ExpiresAt().Sub(got.ObservedAt()); window != 10*time.Minute {
				t.Fatal("the observation was not bounded by the profile TTL", window)
			}
		})
	}
}

// The HTTPS engine refuses a DNS request and a cancelled caller before any
// network work, and rejects concurrency beyond its bound at once.
func TestHTTPSEngineRefusesBeforeNetwork(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	f := newHTTPSFixture(t, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		publish("golib-sso="+observeDigest)(w, r)
	})
	// Registered after the fixture, so it runs first and unblocks a handler
	// still holding the server when the test fails early.
	releaseAll := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseAll)
	engine := httpsObserveEngine(t, f, 1)
	if _, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofDNS)); !errors.Is(err, ErrInvalidInput) || f.queries.Load() != 0 {
		t.Fatal("the HTTPS engine accepted a DNS request", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := engine.Observe(ctx, observeRequest(t, sso.DomainProofHTTPS)); !errors.Is(err, context.Canceled) || f.queries.Load() != 0 {
		t.Fatal("a cancelled caller reached the network", err)
	}
	done := make(chan error, 1)
	go func() { _, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofHTTPS)); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("the admitted call ended before reaching the network", err)
	}
	if _, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofHTTPS)); !errors.Is(err, ErrThrottled) {
		t.Fatal("a call beyond the concurrency bound was not rejected", err)
	}
	releaseAll()
	if err := <-done; err != nil {
		t.Fatal("the admitted HTTPS call failed", err)
	}
}

// Diagnostics of the fetcher and its configuration stay redacted.
func TestHTTPSDiagnosticsAreRedacted(t *testing.T) {
	config := HTTPSFetcherConfig{Timeout: time.Second, RootCAs: x509.NewCertPool()}
	fetcher, err := NewHTTPSFetcher(config)
	if err != nil {
		t.Fatal(err)
	}
	const want = "domainverification.HTTPSFetcher(redacted) domainverification.HTTPSFetcherConfig(redacted) domainverification.HTTPSFetcher(redacted)"
	if got := fmt.Sprintf("%v %+v %#v", fetcher, config, *fetcher); got != want {
		t.Fatal("HTTPS diagnostics are not redacted", got)
	}
}

func httpsEngineWith(t *testing.T, config HTTPSFetcherConfig, now func() time.Time, ttl time.Duration) *Engine {
	t.Helper()
	fetcher, err := NewHTTPSFetcher(config)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := NewProfile(ProfileConfig{Clock: funcClock{now: now}, MaximumDuration: time.Second, ObservationTTL: ttl, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewHTTPSEngine(profile, fetcher)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

// The HTTPS engine refuses a read outside the issued window, caps freshness at
// the challenge expiry, and refuses a window that closed while it fetched.
func TestHTTPSEngineObservationWindow(t *testing.T) {
	f := newHTTPSFixture(t, publish("golib-sso="+observeDigest))
	request := observeRequest(t, sso.DomainProofHTTPS)
	early := request.IssuedAt().Add(-time.Second)
	if _, err := httpsEngineWith(t, f.config, func() time.Time { return early }, time.Minute).Observe(t.Context(), request); !errors.Is(err, ErrInvalidInput) || f.queries.Load() != 0 {
		t.Fatal("a read before issue was observed", err)
	}
	got, err := httpsEngineWith(t, f.config, time.Now, 24*time.Hour).Observe(t.Context(), request)
	if err != nil || got.Classification() != sso.DomainObservedMatch || !got.ExpiresAt().Equal(request.ExpiresAt()) {
		t.Fatal("freshness outlived the challenge", got.ExpiresAt(), err)
	}
	var reads atomic.Int32
	late := func() time.Time {
		if reads.Add(1) == 1 {
			return time.Now()
		}
		return request.ExpiresAt()
	}
	if got, err := httpsEngineWith(t, f.config, late, time.Minute).Observe(t.Context(), request); !errors.Is(err, ErrUnavailable) || got != (sso.DomainProofObservation{}) {
		t.Fatal("a window that closed during the fetch was observed", err)
	}
}

// Cancelling the caller during the fetch returns the cancellation, never an
// observation.
func TestHTTPSEngineCancelledDuringFetch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	f := newHTTPSFixture(t, func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})
	if got, err := httpsObserveEngine(t, f, 1).Observe(ctx, observeRequest(t, sso.DomainProofHTTPS)); !errors.Is(err, context.Canceled) || got != (sso.DomainProofObservation{}) {
		t.Fatal("a cancelled fetch produced an observation", err)
	}
}

// fetch refuses input that is not a canonical registrable domain with a
// lowercase hex digest, and a cancelled caller, before any network work.
func TestHTTPSFetchRefusesBeforeNetwork(t *testing.T) {
	var missing *HTTPSFetcher
	if _, err := missing.fetch(t.Context(), "example.com", observeDigest); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a nil fetcher fetched", err)
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("refused input reached the resolver")
		return nil, errors.New("refused")
	}}
	fetcher, err := NewHTTPSFetcher(HTTPSFetcherConfig{Timeout: time.Second, Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string][2]string{
		"public suffix":    {"co.uk", observeDigest},
		"not canonical":    {"Example.com", observeDigest},
		"short digest":     {"example.com", observeDigest[:63]},
		"uppercase digest": {"example.com", strings.ToUpper(observeDigest)},
	} {
		if class, err := fetcher.fetch(t.Context(), input[0], input[1]); !errors.Is(err, ErrInvalidInput) || class != sso.DomainObservedMalformed {
			t.Fatal(name, "was fetched", class, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if class, err := fetcher.fetch(ctx, "example.com", observeDigest); !errors.Is(err, context.Canceled) || class != sso.DomainObservedTimeout {
		t.Fatal("a cancelled caller was fetched", class, err)
	}
}

// timeoutError is a network read that timed out.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// timeoutConn accepts writes and times out every read, at the vetted peer.
type timeoutConn struct{ net.Conn }

func (timeoutConn) Read([]byte) (int, error) { return 0, timeoutError{} }
func (timeoutConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("93.184.216.34"), Port: 443}
}

func discardingPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	near, far := net.Pipe()
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	go func() { _, _ = io.Copy(io.Discard, far) }()
	return near, far
}

// Every resolution, dial, transport and body failure is a redacted
// unavailability: a timeout when a deadline or network timeout caused it,
// malformed otherwise.
func TestHTTPSFetchFailureMapping(t *testing.T) {
	fetch := func(t *testing.T, config HTTPSFetcherConfig) (sso.DomainObservationClass, error) {
		t.Helper()
		fetcher, err := NewHTTPSFetcher(config)
		if err != nil {
			t.Fatal(err)
		}
		return fetcher.fetch(t.Context(), "example.com", observeDigest)
	}
	expect := func(t *testing.T, class sso.DomainObservationClass, err error, want sso.DomainObservationClass) {
		t.Helper()
		if err != ErrUnavailable || class != want {
			t.Fatal("unexpected failure mapping", class, err)
		}
	}
	t.Run("resolution fails", func(t *testing.T) {
		class, err := fetch(t, HTTPSFetcherConfig{Timeout: time.Second, Resolver: &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("resolver down")
		}}})
		expect(t, class, err, sso.DomainObservedMalformed)
	})
	t.Run("too many addresses", func(t *testing.T) {
		address := observeServer(t, func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg).SetReply(q)
			if q.Question[0].Qtype == dns.TypeA {
				for i := range 17 {
					m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(93, 184, 216, byte(i+1))})
				}
			}
			return m
		})
		class, err := fetch(t, HTTPSFetcherConfig{Timeout: time.Second, Resolver: &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp4", address)
		}}})
		expect(t, class, err, sso.DomainObservedMalformed)
	})
	t.Run("dial fails with a connection", func(t *testing.T) {
		f := newHTTPSFixture(t, publish(""))
		near, far := net.Pipe()
		t.Cleanup(func() { _ = far.Close() })
		f.config.DialContext = func(context.Context, string, string) (net.Conn, error) { return near, errors.New("half dialed") }
		class, err := fetch(t, f.config)
		expect(t, class, err, sso.DomainObservedMalformed)
		// A pipe whose other end is closed refuses a deadline; an open one
		// gets a deadline, so a connection that was never closed fails the
		// test instead of hanging it, and only a close reads as EOF.
		if err := far.SetReadDeadline(time.Now().Add(time.Second)); errors.Is(err, io.ErrClosedPipe) {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		if _, readErr := far.Read(make([]byte, 1)); readErr != io.EOF {
			t.Fatal("the failed dial's connection was not closed", readErr)
		}
	})
	t.Run("dial returns nothing", func(t *testing.T) {
		f := newHTTPSFixture(t, publish(""))
		f.config.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, nil }
		class, err := fetch(t, f.config)
		expect(t, class, err, sso.DomainObservedMalformed)
	})
	t.Run("fetch deadline", func(t *testing.T) {
		f := newHTTPSFixture(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		f.config.Timeout = 250 * time.Millisecond
		class, err := fetch(t, f.config)
		expect(t, class, err, sso.DomainObservedTimeout)
	})
	t.Run("network read timeout", func(t *testing.T) {
		f := newHTTPSFixture(t, publish(""))
		f.config.DialContext = func(context.Context, string, string) (net.Conn, error) {
			near, _ := discardingPipe(t)
			return timeoutConn{Conn: near}, nil
		}
		class, err := fetch(t, f.config)
		expect(t, class, err, sso.DomainObservedTimeout)
	})
	t.Run("body cut short", func(t *testing.T) {
		f := newHTTPSFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			conn, buffer, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = buffer.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 74\r\n\r\ngolib-sso=")
			if err := buffer.Flush(); err != nil {
				t.Error(err)
			}
			_ = conn.Close()
		})
		class, err := fetch(t, f.config)
		expect(t, class, err, sso.DomainObservedMalformed)
	})
}

// Policy bounds the fetcher timeout and admits no IPv6 outside 2000::/3.
func TestHTTPSFetcherAndAddressBounds(t *testing.T) {
	for _, timeout := range []time.Duration{0, time.Microsecond, 31 * time.Second} {
		if _, err := NewHTTPSFetcher(HTTPSFetcherConfig{Timeout: timeout}); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("an out-of-policy timeout was accepted", timeout)
		}
	}
	if publicHTTPSAddress(netip.MustParseAddr("4000::1")) {
		t.Fatal("a global-unicast IPv6 address outside 2000::/3 was admitted")
	}
}
