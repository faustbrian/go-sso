package domainverification

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	sso "github.com/faustbrian/go-sso"
	"github.com/miekg/dns"
)

const observeDigest = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

// observeRequest is a native issued DNS request for example.com, issued a
// minute ago and expiring in an hour.
func observeRequest(t *testing.T, method sso.DomainProofMethod) sso.DomainProofRequest {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	r, err := sso.NewIssuedDomainProofRequest(sso.IssuedDomainProofSpec{
		Claim:   organization.DomainClaim{TenantID: "tenant", OrganizationID: "org", ID: "claim", Domain: "example.com", Version: 1, State: organization.DomainRequested},
		ActorID: "actor", CommandID: identity.CommandID("AAAAAAAAAAAAAAAAAAAAAQ"), Method: method, ChallengeDigest: observeDigest,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), OwnershipVersion: 1, Generation: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// observeServer answers every TXT query with reply; a nil reply never answers.
func observeServer(t *testing.T, reply func(*dns.Msg) *dns.Msg) string {
	t.Helper()
	packet, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if m := reply(q); m != nil {
			_ = w.WriteMsg(m)
		}
	})}
	serveDNS(t, server)
	return packet.LocalAddr().String()
}

func observeEngine(t *testing.T, address string, maximum time.Duration, concurrent int) *Engine {
	t.Helper()
	profile, err := NewProfile(ProfileConfig{Clock: clock.System{}, MaximumDuration: maximum, ObservationTTL: 10 * time.Minute, MaxConcurrent: concurrent})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewDNSResolver(address, maximum, 1232, 8)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine(profile, resolver)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func txt(q *dns.Msg, ttl uint32, value string) *dns.Msg {
	m := new(dns.Msg).SetReply(q)
	m.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl}, Txt: []string{value}}}
	return m
}

// Each DNS answer maps to exactly one observation class. Match, mismatch,
// no data and NXDOMAIN are definite; server failure, truncation and
// malformed answers are returned with ErrUnavailable, never as ownership
// loss or success. A matching answer's TTL bounds the observation.
func TestEngineObserveClassifiesDNSAnswers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply func(*dns.Msg) *dns.Msg
		class sso.DomainObservationClass
		err   error
	}{
		{"match", func(q *dns.Msg) *dns.Msg { return txt(q, 42, "golib-sso="+observeDigest) }, sso.DomainObservedMatch, nil},
		{"mismatch", func(q *dns.Msg) *dns.Msg { return txt(q, 42, "golib-sso="+strings.Repeat("0", 64)) }, sso.DomainObservedMismatch, nil},
		{"no data", func(q *dns.Msg) *dns.Msg { return new(dns.Msg).SetReply(q) }, sso.DomainObservedNoData, nil},
		{"nxdomain", func(q *dns.Msg) *dns.Msg { return new(dns.Msg).SetRcode(q, dns.RcodeNameError) }, sso.DomainObservedNXDOMAIN, nil},
		{"server failure", func(q *dns.Msg) *dns.Msg { return new(dns.Msg).SetRcode(q, dns.RcodeServerFailure) }, sso.DomainObservedServerFailure, ErrUnavailable},
		{"truncated", func(q *dns.Msg) *dns.Msg { m := new(dns.Msg).SetReply(q); m.Truncated = true; return m }, sso.DomainObservedTruncated, ErrUnavailable},
		{"alias", func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg).SetReply(q)
			m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 42}, Target: "other.example.com."}}
			return m
		}, sso.DomainObservedMalformed, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := observeEngine(t, observeServer(t, tc.reply), time.Second, 1)
			got, err := engine.Observe(t.Context(), observeRequest(t, sso.DomainProofDNS))
			if !errors.Is(err, tc.err) && (tc.err != nil || err != nil) {
				t.Fatal("unexpected error", err)
			}
			if got.Classification() != tc.class || got.Source() != sso.DomainSourceDNS {
				t.Fatal("unexpected observation", got.Classification(), got.Source())
			}
			if tc.class == sso.DomainObservedMatch {
				if ttl := got.ExpiresAt().Sub(got.ObservedAt()); ttl != 42*time.Second {
					t.Fatal("the answer TTL did not bound the observation", ttl)
				}
			}
		})
	}
}

// A resolver that never answers is a timeout, reported unavailable; a
// cancelled caller gets context.Canceled and no observation.
func TestEngineObserveTimeoutAndCancellation(t *testing.T) {
	silent := observeServer(t, func(*dns.Msg) *dns.Msg { return nil })
	got, err := observeEngine(t, silent, 250*time.Millisecond, 1).Observe(t.Context(), observeRequest(t, sso.DomainProofDNS))
	if !errors.Is(err, ErrUnavailable) || got.Classification() != sso.DomainObservedTimeout {
		t.Fatal("an unanswered query was not a reported timeout", got.Classification(), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := observeEngine(t, silent, time.Second, 1).Observe(ctx, observeRequest(t, sso.DomainProofDNS)); !errors.Is(err, context.Canceled) || got != (sso.DomainProofObservation{}) {
		t.Fatal("a cancelled caller got an observation", err)
	}
}

// serveDNS starts server and stops it when the test ends. It waits for the
// server to start, so a test that fails at once still shuts down a running
// server instead of leaving ActivateAndServe to start after Shutdown and
// block the cleanup forever.
func serveDNS(t *testing.T, server *dns.Server) {
	t.Helper()
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-done:
		t.Fatal("the DNS fixture did not start", err)
	}
	t.Cleanup(func() { _ = server.Shutdown(); <-done })
}
