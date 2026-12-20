package sso

import (
	"strings"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
)

func TestIssuedDomainProofRequestRetainsExactNativeGenerationWithoutAuthority(t *testing.T) {
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	spec := IssuedDomainProofSpec{Claim: organization.DomainClaim{TenantID: "tenant", OrganizationID: "org", ID: "claim", Domain: "example.com", State: organization.DomainRequested, Version: 1}, ActorID: "owner", CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", Method: DomainProofDNS, ChallengeDigest: strings.Repeat("a", 64), IssuedAt: at, ExpiresAt: at.Add(time.Hour), OwnershipVersion: 7, Generation: 1}
	request, err := NewIssuedDomainProofRequest(spec)
	if err != nil || request.Validate() != nil || request.Claim() != spec.Claim || request.ChallengeDigest() != spec.ChallengeDigest || request.CommandID() != spec.CommandID || request.OwnershipVersion() != 7 || request.Generation() != 1 {
		t.Fatal("original native observation request lost selected issuance", err)
	}
	changed := spec
	changed.Generation++
	successor, err := NewIssuedDomainProofRequest(changed)
	if err != nil || successor == request {
		t.Fatal("different native generation reused original observation custody", err)
	}
	for _, mutate := range []func(*IssuedDomainProofSpec){
		func(s *IssuedDomainProofSpec) { s.Generation = 0 },
		func(s *IssuedDomainProofSpec) { s.OwnershipVersion = 0 },
		func(s *IssuedDomainProofSpec) { s.Claim.Version = 2 },
		func(s *IssuedDomainProofSpec) { s.Claim.Domain = "EXAMPLE.COM" },
		func(s *IssuedDomainProofSpec) { s.ChallengeDigest = strings.Repeat("A", 64) },
		func(s *IssuedDomainProofSpec) { s.ExpiresAt = s.IssuedAt },
	} {
		invalid := spec
		mutate(&invalid)
		if _, err := NewIssuedDomainProofRequest(invalid); err == nil {
			t.Fatal("invalid native issuance metadata reached observation")
		}
	}
}
