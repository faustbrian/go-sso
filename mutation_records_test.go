package sso

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// Each field a challenge record validates is refused alone, and its byte
// and window bounds are exact.
func TestChallengeRecordRefusesEachFieldAlone(t *testing.T) {
	if err := testProofRequest().record.Validate(); err != nil {
		t.Fatal("the fixture record was refused", err)
	}
	for name, change := range map[string]func(*ChallengeRecord){
		"tenant":               func(r *ChallengeRecord) { r.Claim.TenantID = "" },
		"organization":         func(r *ChallengeRecord) { r.Claim.OrganizationID = "" },
		"claim":                func(r *ChallengeRecord) { r.Claim.ID = "" },
		"actor":                func(r *ChallengeRecord) { r.ActorID = "" },
		"correlation":          func(r *ChallengeRecord) { r.CorrelationID = "" },
		"oversized capability": func(r *ChallengeRecord) { r.Capability = strings.Repeat("c", 16<<10+1) },
		"network digest":       func(r *ChallengeRecord) { r.NetworkDigest = "short" },
		"uncanonical domain":   func(r *ChallengeRecord) { r.Claim.Domain = "Example.com" },
		"command":              func(r *ChallengeRecord) { r.CommandID = "not-a-command" },
		"challenge digest":     func(r *ChallengeRecord) { r.ChallengeDigest = "short" },
		// A zero issue time with an expiry an hour later passes the window
		// checks, so only the zero test refuses it.
		"no issue time":     func(r *ChallengeRecord) { r.IssuedAt, r.ExpiresAt = time.Time{}, time.Time{}.Add(time.Hour) },
		"window over a day": func(r *ChallengeRecord) { r.ExpiresAt = r.IssuedAt.Add(24*time.Hour + time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			r := testProofRequest().record
			change(&r)
			if err := r.Validate(); !errors.Is(err, ErrInvalidInput) {
				t.Fatal("a record with one bad field validated", err)
			}
		})
	}
	for name, change := range map[string]func(*ChallengeRecord){
		"capability at 16 KiB": func(r *ChallengeRecord) { r.Capability = strings.Repeat("c", 16<<10) },
		"window of a day":      func(r *ChallengeRecord) { r.ExpiresAt = r.IssuedAt.Add(24 * time.Hour) },
		"128-byte identifiers": func(r *ChallengeRecord) { r.Claim.TenantID = identity.TenantID(strings.Repeat("t", 128)) },
	} {
		t.Run(name, func(t *testing.T) {
			r := testProofRequest().record
			change(&r)
			if err := r.Validate(); err != nil {
				t.Fatal("a record at a bound was refused", err)
			}
		})
	}
}

func issuedSpec() IssuedDomainProofSpec {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	return IssuedDomainProofSpec{
		Claim:   organization.DomainClaim{TenantID: "tenant", OrganizationID: "org", ID: "claim", Domain: "example.com", Version: 1, State: organization.DomainRequested},
		ActorID: "actor", CommandID: identity.CommandID("AAAAAAAAAAAAAAAAAAAAAQ"), Method: DomainProofDNS, ChallengeDigest: strings.Repeat("a", 64),
		IssuedAt: now, ExpiresAt: now.Add(time.Hour), OwnershipVersion: 1, Generation: 1,
	}
}

// Issued request metadata refuses each time-handling fault alone and keeps
// its window and TXT-owner bounds exact; the owner bound applies only to DNS.
func TestIssuedDomainProofSpecBounds(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	longest := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("c", 46) + ".com" // 242
	tooLong := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("c", 47) + ".com" // 243
	helsinki := time.FixedZone("EET", 2*60*60)
	for name, change := range map[string]func(*IssuedDomainProofSpec){
		"issued outside UTC":        func(s *IssuedDomainProofSpec) { s.IssuedAt = s.IssuedAt.In(helsinki) },
		"expiry outside UTC":        func(s *IssuedDomainProofSpec) { s.ExpiresAt = s.ExpiresAt.In(helsinki) },
		"issued below microseconds": func(s *IssuedDomainProofSpec) { s.IssuedAt = s.IssuedAt.Add(time.Nanosecond) },
		"expiry below microseconds": func(s *IssuedDomainProofSpec) { s.ExpiresAt = s.ExpiresAt.Add(time.Nanosecond) },
		"window over a day":         func(s *IssuedDomainProofSpec) { s.ExpiresAt = s.IssuedAt.Add(24*time.Hour + time.Microsecond) },
		"command":                   func(s *IssuedDomainProofSpec) { s.CommandID = "not-a-command" },
		"DNS owner over 254":        func(s *IssuedDomainProofSpec) { s.Claim.Domain = tooLong },
	} {
		t.Run(name, func(t *testing.T) {
			s := issuedSpec()
			change(&s)
			if err := s.validate(); !errors.Is(err, ErrInvalidInput) {
				t.Fatal("issued metadata with one fault validated", err)
			}
		})
	}
	for name, change := range map[string]func(*IssuedDomainProofSpec){
		"window of a day":          func(s *IssuedDomainProofSpec) { s.ExpiresAt = s.IssuedAt.Add(24 * time.Hour) },
		"DNS owner of 254":         func(s *IssuedDomainProofSpec) { s.Claim.Domain = longest },
		"HTTPS with a long domain": func(s *IssuedDomainProofSpec) { s.Method, s.Claim.Domain = DomainProofHTTPS, tooLong },
	} {
		t.Run(name, func(t *testing.T) {
			s := issuedSpec()
			change(&s)
			if err := s.validate(); err != nil {
				t.Fatal("issued metadata at a bound was refused", err)
			}
		})
	}
}

// safe accepts 128 bytes and refuses empty, oversized and invalid UTF-8
// identifiers.
func TestSafeIdentifierBounds(t *testing.T) {
	if !safe(strings.Repeat("s", 128)) || safe("") || safe(strings.Repeat("s", 129)) || safe("a\xffb") {
		t.Fatal("an identifier bound moved")
	}
}
