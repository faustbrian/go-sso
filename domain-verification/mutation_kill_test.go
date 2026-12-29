package domainverification

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
	"github.com/miekg/dns"
)

// Domain bounds are exact: a one-character label, a 63-character label, a
// 253-character name and the digits and letters at the ends of each range
// are accepted, and a label IDNA cannot decode is refused.
func TestCanonicalDomainBoundaries(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	// 63+1+63+1+63+1+57+1+3 = 253 characters.
	long := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 57) + ".com"
	if len(long) != 253 {
		t.Fatalf("the 253-character fixture has %d characters", len(long))
	}
	for _, input := range []string{"a.example.com", label63 + ".com", long, "z0.example.com", "a9.example.com"} {
		got, err := canonicalDomain(input)
		if err != nil || got != input {
			t.Fatalf("%q was refused or changed: %q, %v", input, got, err)
		}
	}
	// Fullwidth letters are three bytes each and IDNA maps them to ASCII, so
	// this 383-byte input would shrink to a valid 131-byte name; the byte
	// bound applies to the input before IDNA.
	fullwidth := strings.Repeat("\uff41", 63) + "." + strings.Repeat("\uff41", 63) + ".com"
	if len(fullwidth) != 383 {
		t.Fatalf("the fullwidth fixture has %d bytes", len(fullwidth))
	}
	for _, input := range []string{"xn--zz.com", strings.Repeat("a", 64) + ".com", long[:252] + "mo", fullwidth} {
		if _, err := canonicalDomain(input); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%q was accepted", input)
		}
	}
}

func dnsQueryAndReply() (*dns.Msg, *dns.Msg) {
	query := new(dns.Msg).SetQuestion("_golib-sso.example.com.", dns.TypeTXT)
	reply := new(dns.Msg).SetReply(query)
	reply.Question = append([]dns.Question(nil), query.Question...)
	return query, reply
}

func txtRecord(owner string, ttl uint32, chunks ...string) *dns.TXT {
	return &dns.TXT{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl}, Txt: chunks}
}

// Each refusal of the DNS answer stands alone, and the record, byte and TTL
// bounds are exact.
func TestDNSAnswerBoundaries(t *testing.T) {
	query, _ := dnsQueryAndReply()
	if got := classifyDNSAnswer(query, nil, 8, 1232); got.class != dnsMalformed {
		t.Fatal("a missing answer was classified", got.class)
	}
	_, notResponse := dnsQueryAndReply()
	notResponse.Response = false
	if got := classifyDNSAnswer(query, notResponse, 8, 1232); got.class != dnsMalformed {
		t.Fatal("a message that is not a response was classified", got.class)
	}
	owner := query.Question[0].Name
	_, full := dnsQueryAndReply()
	full.Answer = []dns.RR{txtRecord(owner, 60, "a"), txtRecord(owner, 30, "b")}
	full.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.example.com."}}
	full.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "ns.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}}}
	got := classifyDNSAnswer(query, full, 4, 1232)
	if got.class != dnsAnswer || len(got.records) != 2 || got.ttl != 30*time.Second {
		t.Fatal("four records across every section, within a budget of four, were not read with the lowest TTL", got.class, got.records, got.ttl)
	}
	if got := classifyDNSAnswer(query, full, 3, 1232); got.class != dnsMalformed {
		t.Fatal("four records across every section passed a budget of three", got.class)
	}
	_, exact := dnsQueryAndReply()
	exact.Answer = []dns.RR{txtRecord(owner, 60, "abc", "de")}
	if got := classifyDNSAnswer(query, exact, 8, 5); got.class != dnsAnswer || len(got.records) != 1 || got.records[0] != "abcde" {
		t.Fatal("a record of exactly the byte budget was refused", got.class, got.records)
	}
	if got := classifyDNSAnswer(query, exact, 8, 4); got.class != dnsMalformed {
		t.Fatal("a record over the byte budget was read", got.class)
	}
}

// The constructors accept every documented bound exactly.
func TestConstructorsAcceptTheirExactBounds(t *testing.T) {
	for _, c := range []ProfileConfig{
		{Clock: funcClock{now: time.Now}, MaximumDuration: time.Millisecond, ObservationTTL: time.Second, MaxConcurrent: 1},
		{Clock: funcClock{now: time.Now}, MaximumDuration: 30 * time.Second, ObservationTTL: 24 * time.Hour, MaxConcurrent: 1024},
	} {
		if _, err := NewProfile(c); err != nil {
			t.Fatal("a profile at its bounds was refused", c.MaximumDuration, c.ObservationTTL, c.MaxConcurrent, err)
		}
	}
	for _, r := range []struct {
		timeout time.Duration
		bytes   uint16
		records int
	}{{time.Millisecond, 512, 1}, {30 * time.Second, 4096, 64}} {
		if _, err := NewDNSResolver("127.0.0.1:53", r.timeout, r.bytes, r.records); err != nil {
			t.Fatal("a resolver at its bounds was refused", r, err)
		}
	}
	profile, err := NewProfile(ProfileConfig{Clock: funcClock{now: time.Now}, MaximumDuration: time.Second, ObservationTTL: time.Minute, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, timeout := range []time.Duration{time.Millisecond, 30 * time.Second} {
		fetcher, err := NewHTTPSFetcher(HTTPSFetcherConfig{Timeout: timeout})
		if err != nil {
			t.Fatal("a fetcher at its timeout bound was refused", timeout, err)
		}
		if _, err := NewHTTPSEngine(profile, fetcher); err != nil {
			t.Fatal("an HTTPS engine at its timeout bound was refused", timeout, err)
		}
	}
}

// Each refusal of NewHTTPSEngine stands alone.
func TestNewHTTPSEngineRefusesEachMissingPartAlone(t *testing.T) {
	profile, err := NewProfile(ProfileConfig{Clock: funcClock{now: time.Now}, MaximumDuration: time.Second, ObservationTTL: time.Minute, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	valid := func(t *testing.T) *HTTPSFetcher {
		fetcher, err := NewHTTPSFetcher(HTTPSFetcherConfig{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return fetcher
	}
	for name, tc := range map[string]struct {
		profile Profile
		fetcher func(*testing.T) *HTTPSFetcher
	}{
		"no clock":   {Profile{}, valid},
		"no fetcher": {profile, func(*testing.T) *HTTPSFetcher { return nil }},
		"timeout below a millisecond": {profile, func(t *testing.T) *HTTPSFetcher {
			f := valid(t)
			f.timeout = time.Millisecond - 1
			return f
		}},
		"timeout above thirty seconds": {profile, func(t *testing.T) *HTTPSFetcher {
			f := valid(t)
			f.timeout = 30*time.Second + 1
			return f
		}},
		"no resolver": {profile, func(t *testing.T) *HTTPSFetcher { f := valid(t); f.resolver = nil; return f }},
		"no dialer":   {profile, func(t *testing.T) *HTTPSFetcher { f := valid(t); f.dial = nil; return f }},
	} {
		t.Run(name, func(t *testing.T) {
			if engine, err := NewHTTPSEngine(tc.profile, tc.fetcher(t)); engine != nil || !errors.Is(err, ErrInvalidInput) {
				t.Fatal("an engine with one missing part was built", err)
			}
		})
	}
}

// A zone makes even a global IPv6 address unusable as an HTTPS destination.
func TestPublicHTTPSAddressRefusesAZone(t *testing.T) {
	if !publicHTTPSAddress(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatal("the zoneless global address was refused")
	}
	if publicHTTPSAddress(netip.MustParseAddr("2606:4700:4700::1111%eth0")) {
		t.Fatal("a zoned global address was accepted")
	}
}

// A 242-character domain gives the longest TXT owner the wire allows, 254
// octets with the root, and is observed; a matching record anywhere among
// several answers matches wherever it comes.
func TestObserveAcceptsTheLongestOwnerAndAnyMatchingRecord(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	domain := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("c", 46) + ".com"
	if len(domain) != 242 || len("_golib-sso."+domain+".") != 254 {
		t.Fatalf("the fixture domain has %d characters", len(domain))
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	// The match comes first in one answer and second in the other, so
	// neither the first nor the last record alone decides it.
	for _, matchFirst := range []bool{true, false} {
		address := observeServer(t, func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg).SetReply(q)
			owner := q.Question[0].Name
			match, other := txtRecord(owner, 60, "golib-sso="+observeDigest), txtRecord(owner, 60, "golib-sso=other")
			m.Answer = []dns.RR{other, match}
			if matchFirst {
				m.Answer = []dns.RR{match, other}
			}
			return m
		})
		engine := dnsEngineWith(t, address, func() time.Time { return now }, time.Minute)
		for _, d := range []string{domain, "example.com"} {
			observation, err := engine.Observe(t.Context(), observeRequestFor(t, sso.DomainProofDNS, d, now.Add(-time.Minute), now.Add(time.Hour)))
			if err != nil || observation.Classification() != sso.DomainObservedMatch {
				t.Fatal("a matching record was not observed as a match for", d, "first:", matchFirst, observation.Classification(), err)
			}
		}
	}
}

// The fetcher accepts exactly 16 resolved addresses and a 128-byte body:
// the body is read and compared, so a wrong one is a mismatch, not
// malformed.
func TestHTTPSFetchAcceptsItsExactBounds(t *testing.T) {
	addresses := func(t *testing.T, f *httpsFixture, count int) {
		address := observeServer(t, func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg).SetReply(q)
			if q.Question[0].Qtype == dns.TypeA {
				for i := range count {
					m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(93, 184, 216, byte(i+1))})
				}
			}
			return m
		})
		f.config.Resolver = &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp4", address)
		}}
		f.config.DialContext = func(ctx context.Context, network, destination string) (net.Conn, error) {
			peer, err := netip.ParseAddrPort(destination)
			if err != nil || network != "tcp" || peer.Port() != 443 {
				return nil, errors.New("fixture destination rejected")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", f.server.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return pinnedFixtureConn{Conn: conn, destination: net.TCPAddrFromAddrPort(peer)}, nil
		}
	}
	fetch := func(t *testing.T, f *httpsFixture) (sso.DomainObservationClass, error) {
		fetcher, err := NewHTTPSFetcher(f.config)
		if err != nil {
			t.Fatal(err)
		}
		return fetcher.fetch(t.Context(), "example.com", observeDigest)
	}
	f := newHTTPSFixture(t, publish("golib-sso="+observeDigest))
	addresses(t, f, 16)
	if class, err := fetch(t, f); err != nil || class != sso.DomainObservedMatch {
		t.Fatal("sixteen resolved addresses were refused", class, err)
	}
	body := strings.Repeat("x", 128)
	f = newHTTPSFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "128")
		_, _ = w.Write([]byte(body))
	})
	if class, err := fetch(t, f); err != nil || class != sso.DomainObservedMismatch {
		t.Fatal("a 128-byte body was not read and compared", class, err)
	}
}

// The default dialer turns TCP keep-alive probes off: a fetch can wait up
// to 30 seconds, and a probe answered by a peer that lost its state would
// turn a timeout into a reset.
func TestDefaultHTTPSDialerDisablesKeepAlive(t *testing.T) {
	dialer := defaultHTTPSDialer(time.Second)
	if dialer.KeepAlive >= 0 || dialer.Timeout != time.Second {
		t.Fatal("the default dialer enables keep-alive or loses its timeout", dialer.KeepAlive, dialer.Timeout)
	}
}
