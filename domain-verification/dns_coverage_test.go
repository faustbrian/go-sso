package domainverification

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	sso "github.com/faustbrian/go-sso"
	"github.com/miekg/dns"
)

// Concurrency beyond MaxConcurrent is rejected at once, not queued.
func TestEngineObserveRejectsBeyondConcurrency(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	engine := observeEngine(t, observeServer(t, func(q *dns.Msg) *dns.Msg {
		entered <- struct{}{}
		<-release
		return txt(q, 42, "golib-sso="+observeDigest)
	}), time.Second, 1)
	// Registered after the fixture, so it runs first and unblocks a handler
	// still holding the server when the test fails early.
	releaseAll := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseAll)
	done := make(chan error, 1)
	go func() { _, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofDNS)); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("the admitted call ended before reaching the network", err)
	}
	if _, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofDNS)); !errors.Is(err, ErrThrottled) {
		t.Fatal("a call beyond the concurrency bound was not rejected", err)
	}
	releaseAll()
	if err := <-done; err != nil {
		t.Fatal("the admitted call failed", err)
	}
}

// Observe refuses requests it cannot serve before any query: no engine, an
// HTTPS request on the DNS engine, and an expiry that leaves no observation
// window once the answer's TTL is zero.
func TestEngineObserveRefusesUnservableRequests(t *testing.T) {
	var missing *Engine
	if _, err := missing.Observe(t.Context(), observeRequest(t, sso.DomainProofDNS)); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a nil engine observed", err)
	}
	var queried atomic.Int32
	engine := observeEngine(t, observeServer(t, func(q *dns.Msg) *dns.Msg { queried.Add(1); return txt(q, 0, "golib-sso="+observeDigest) }), time.Second, 1)
	if _, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofHTTPS)); !errors.Is(err, ErrInvalidInput) || queried.Load() != 0 {
		t.Fatal("the DNS engine accepted an HTTPS request", err, queried.Load())
	}
	if _, err := engine.Observe(t.Context(), sso.DomainProofRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("an invalid request was observed", err)
	}
	if _, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofDNS)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("a zero-TTL answer produced an already expired observation", err)
	}
}

// Construction refuses every out-of-policy bound, and the public diagnostics
// stay redacted.
func TestConstructorsRefuseOutOfPolicyBounds(t *testing.T) {
	good := ProfileConfig{Clock: clock.System{}, MaximumDuration: time.Second, ObservationTTL: time.Minute, MaxConcurrent: 1}
	for name, mutate := range map[string]func(*ProfileConfig){
		"no clock":             func(c *ProfileConfig) { c.Clock = nil },
		"duration too short":   func(c *ProfileConfig) { c.MaximumDuration = time.Microsecond },
		"duration too long":    func(c *ProfileConfig) { c.MaximumDuration = 31 * time.Second },
		"ttl too short":        func(c *ProfileConfig) { c.ObservationTTL = time.Millisecond },
		"ttl too long":         func(c *ProfileConfig) { c.ObservationTTL = 25 * time.Hour },
		"no concurrency":       func(c *ProfileConfig) { c.MaxConcurrent = 0 },
		"too much concurrency": func(c *ProfileConfig) { c.MaxConcurrent = 1025 },
	} {
		c := good
		mutate(&c)
		if _, err := NewProfile(c); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(name, "was accepted")
		}
	}
	for _, args := range []struct {
		address string
		timeout time.Duration
		bytes   uint16
		records int
	}{
		{"resolver.example:53", time.Second, 1232, 8}, {"127.0.0.1:0", time.Second, 1232, 8}, {"0.0.0.0:53", time.Second, 1232, 8},
		{"127.0.0.1:53", 0, 1232, 8}, {"127.0.0.1:53", time.Minute, 1232, 8}, {"127.0.0.1:53", time.Second, 511, 8},
		{"127.0.0.1:53", time.Second, 4097, 8}, {"127.0.0.1:53", time.Second, 1232, 0}, {"127.0.0.1:53", time.Second, 1232, 65},
	} {
		if _, err := NewDNSResolver(args.address, args.timeout, args.bytes, args.records); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("resolver accepted", args)
		}
	}
	profile, err := NewProfile(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewEngine(profile, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("an engine without a resolver was built", err)
	}
	if _, err := NewEngine(Profile{}, &DNSResolver{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("an engine without a profile was built", err)
	}
	if ErrThrottled.Error() != "sso/domain-verification: concurrency exhausted" {
		t.Fatal("the stable error text changed")
	}
	if text := fmt.Sprintf("%v %+v", Engine{}, &Engine{}); strings.Contains(text, "resolver") || !strings.Contains(text, "redacted") {
		t.Fatal("engine diagnostics are not redacted", text)
	}
}

// funcClock reads the time from now; every other clock use is the system's.
type funcClock struct {
	clock.System
	now func() time.Time
}

func (c funcClock) Now() time.Time { return c.now() }

// observeRequestFor is observeRequest with an explicit domain and window.
func observeRequestFor(t *testing.T, method sso.DomainProofMethod, domain string, issued, expires time.Time) sso.DomainProofRequest {
	t.Helper()
	r, err := sso.NewIssuedDomainProofRequest(sso.IssuedDomainProofSpec{
		Claim:   organization.DomainClaim{TenantID: "tenant", OrganizationID: "org", ID: "claim", Domain: domain, Version: 1, State: organization.DomainRequested},
		ActorID: "actor", CommandID: identity.CommandID("AAAAAAAAAAAAAAAAAAAAAQ"), Method: method, ChallengeDigest: observeDigest,
		IssuedAt: issued.UTC().Truncate(time.Microsecond), ExpiresAt: expires.UTC().Truncate(time.Microsecond), OwnershipVersion: 1, Generation: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func dnsEngineWith(t *testing.T, address string, now func() time.Time, ttl time.Duration) *Engine {
	t.Helper()
	profile, err := NewProfile(ProfileConfig{Clock: funcClock{now: now}, MaximumDuration: time.Second, ObservationTTL: ttl, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewDNSResolver(address, time.Second, 1232, 8)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine(profile, resolver)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

// junkServer answers every datagram with bytes that are not a DNS message.
func junkServer(t *testing.T) string {
	t.Helper()
	packet, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })
	go func() {
		buffer := make([]byte, 4096)
		for {
			_, peer, err := packet.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = packet.WriteTo([]byte("junk"), peer)
		}
	}()
	return packet.LocalAddr().String()
}

// A claim that is a public suffix passes the native request contract but is
// not a registrable domain here, so the engine refuses it before any query.
func TestEngineObserveRefusesNonRegistrableClaims(t *testing.T) {
	var queried atomic.Int32
	engine := observeEngine(t, observeServer(t, func(q *dns.Msg) *dns.Msg { queried.Add(1); return txt(q, 60, "") }), time.Second, 1)
	now := time.Now()
	for _, domain := range []string{"co.uk", "blogspot.com"} {
		if _, err := engine.Observe(t.Context(), observeRequestFor(t, sso.DomainProofDNS, domain, now.Add(-time.Minute), now.Add(time.Hour))); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("a public suffix claim was observed", domain, err)
		}
	}
	// One served query proves the server was live while the refusals sent none.
	if _, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofDNS)); err != nil || queried.Load() != 1 {
		t.Fatal("refused claims reached the resolver", queried.Load(), err)
	}
}

// A read that starts outside the issued window is refused before any query.
func TestEngineObserveRefusesReadsOutsideTheChallengeWindow(t *testing.T) {
	var queried atomic.Int32
	address := observeServer(t, func(q *dns.Msg) *dns.Msg { queried.Add(1); return txt(q, 60, "golib-sso="+observeDigest) })
	now := time.Now().UTC().Truncate(time.Microsecond)
	request := observeRequestFor(t, sso.DomainProofDNS, "example.com", now, now.Add(time.Hour))
	for name, at := range map[string]time.Time{"before issue": now.Add(-time.Second), "at expiry": now.Add(time.Hour)} {
		if _, err := dnsEngineWith(t, address, func() time.Time { return at }, time.Minute).Observe(t.Context(), request); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(name, "was observed", err)
		}
	}
	if _, err := dnsEngineWith(t, address, time.Now, time.Minute).Observe(t.Context(), request); err != nil || queried.Load() != 1 {
		t.Fatal("out-of-window reads reached the resolver", queried.Load(), err)
	}
}

// Neither the profile TTL nor a longer DNS TTL extends freshness past the
// challenge expiry.
func TestEngineObserveCapsFreshnessAtChallengeExpiry(t *testing.T) {
	address := observeServer(t, func(q *dns.Msg) *dns.Msg { return txt(q, 86400, "golib-sso="+observeDigest) })
	request := observeRequest(t, sso.DomainProofDNS)
	got, err := dnsEngineWith(t, address, time.Now, 24*time.Hour).Observe(t.Context(), request)
	if err != nil || got.Classification() != sso.DomainObservedMatch || !got.ExpiresAt().Equal(request.ExpiresAt()) {
		t.Fatal("freshness outlived the challenge", got.ExpiresAt(), request.ExpiresAt(), err)
	}
}

// A clock that steps backward during a zero-TTL read leaves an empty window,
// which is refused rather than built.
func TestEngineObserveRefusesAnEmptyWindowFromABackwardClock(t *testing.T) {
	address := observeServer(t, func(q *dns.Msg) *dns.Msg { return txt(q, 0, "golib-sso="+observeDigest) })
	start := time.Now().UTC().Truncate(time.Microsecond)
	var reads atomic.Int32
	backward := func() time.Time {
		if reads.Add(1) == 1 {
			return start
		}
		return start.Add(-time.Second)
	}
	if got, err := dnsEngineWith(t, address, backward, time.Minute).Observe(t.Context(), observeRequest(t, sso.DomainProofDNS)); !errors.Is(err, ErrInvalidInput) || got != (sso.DomainProofObservation{}) {
		t.Fatal("an empty observation window was built", err)
	}
}

// Cancelling the caller during an in-flight query returns the cancellation,
// never an observation.
func TestEngineObserveCancelledDuringLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	engine := observeEngine(t, observeServer(t, func(*dns.Msg) *dns.Msg { cancel(); return nil }), time.Second, 1)
	if got, err := engine.Observe(ctx, observeRequest(t, sso.DomainProofDNS)); !errors.Is(err, context.Canceled) || got != (sso.DomainProofObservation{}) {
		t.Fatal("a cancelled in-flight query produced an observation", err)
	}
}

// A reply that is not a DNS message is a malformed observation reported as
// unavailable.
func TestEngineObserveReportsUndecodableRepliesAsMalformed(t *testing.T) {
	got, err := observeEngine(t, junkServer(t), time.Second, 1).Observe(t.Context(), observeRequest(t, sso.DomainProofDNS))
	if !errors.Is(err, ErrUnavailable) || got.Classification() != sso.DomainObservedMalformed {
		t.Fatal("an undecodable reply was not malformed", got.Classification(), err)
	}
}

// flipContext reports no error on its first check and cancellation after,
// as a caller cancelled between two checks does.
type flipContext struct {
	context.Context
	checks atomic.Int32
}

func (c *flipContext) Err() error {
	if c.checks.Add(1) == 1 {
		return nil
	}
	return context.Canceled
}

// lookup maps each failure to the caller's cancellation, its own deadline or
// a redacted unavailability, never a raw network error.
func TestDNSLookupFailureMapping(t *testing.T) {
	var missing *DNSResolver
	if _, err := missing.lookup(t.Context(), "_golib-sso.example.com."); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a nil resolver looked up", err)
	}
	undialable := &DNSResolver{address: "not-an-endpoint", timeout: time.Second, maximumBytes: 1232, maximumRecords: 8}
	if _, err := undialable.lookup(t.Context(), "_golib-sso.example.com."); err != ErrUnavailable {
		t.Fatal("a dial failure was not redacted", err)
	}
	if _, err := undialable.lookup(&flipContext{Context: context.Background()}, "_golib-sso.example.com."); err != context.Canceled {
		t.Fatal("a caller cancelled during dial was not reported", err)
	}
	// A spent budget expires the lookup's own context before it dials.
	spent := &DNSResolver{address: "127.0.0.1:9", timeout: -time.Second, maximumBytes: 1232, maximumRecords: 8}
	if _, err := spent.lookup(context.Background(), "_golib-sso.example.com."); err != context.DeadlineExceeded {
		t.Fatal("a dial after the lookup deadline was not the lookup deadline", err)
	}
	silent := &DNSResolver{address: observeServer(t, func(*dns.Msg) *dns.Msg { return nil }), timeout: 250 * time.Millisecond, maximumBytes: 1232, maximumRecords: 8}
	if got, err := silent.lookup(context.Background(), "_golib-sso.example.com."); err != context.DeadlineExceeded || got.class != dnsNone {
		t.Fatal("an unanswered exchange was not the lookup deadline", got.class, err)
	}
	if got := classifyDNSAnswer(nil, nil, 8, 1232); got.class != dnsMalformed {
		t.Fatal("a missing exchange was not malformed", got.class)
	}
}

// pendingDeadline is a caller context whose deadline has been reached or is
// near while its timer has not yet cancelled it: Deadline is reported, Err
// and Done are not, as in the instant before a real deadline fires.
type pendingDeadline struct {
	context.Context
	at time.Time
}

func (c pendingDeadline) Deadline() (time.Time, bool) { return c.at, true }

// A network timeout raised by the caller's deadline before any context
// reports it is still the lookup deadline, both at dial and during the
// exchange.
func TestDNSLookupMapsNetworkTimeoutsToTheDeadline(t *testing.T) {
	resolver := &DNSResolver{address: observeServer(t, func(*dns.Msg) *dns.Msg { return nil }), timeout: time.Second, maximumBytes: 1232, maximumRecords: 8}
	if got, err := resolver.lookup(pendingDeadline{Context: context.Background(), at: time.Now().Add(-time.Second)}, "_golib-sso.example.com."); err != context.DeadlineExceeded || got.class != dnsNone {
		t.Fatal("a dial past the caller's deadline was not the lookup deadline", got.class, err)
	}
	if got, err := resolver.lookup(pendingDeadline{Context: context.Background(), at: time.Now().Add(250 * time.Millisecond)}, "_golib-sso.example.com."); err != context.DeadlineExceeded || got.class != dnsNone {
		t.Fatal("a read past the caller's deadline was not the lookup deadline", got.class, err)
	}
}
