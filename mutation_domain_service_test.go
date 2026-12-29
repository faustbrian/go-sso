package sso_test

import (
	"errors"
	"strings"
	"testing"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// A missing service or context is refused as invalid input even with an
// otherwise valid request or key, never dereferenced.
func TestDomainServiceRefusesAMissingServiceOrContext(t *testing.T) {
	f := newDomainFlow(t, false)
	request := f.challenge(t).Request()
	var missing *sso.Service
	if _, err := missing.VerifyDomain(t.Context(), request); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a missing service verified", err)
	}
	//glippy:ignore nil-context -- a missing context is the refusal under test
	if _, err := f.service.VerifyDomain(nil, request); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a missing context verified", err)
	}
	key := organization.DomainProofKey{TenantID: "tenant-a", OrganizationID: "org", ClaimID: "claim"}
	if _, err := missing.GetDomainProof(t.Context(), key); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a missing service read proof", err)
	}
	//glippy:ignore nil-context -- a missing context is the refusal under test
	if _, err := f.service.GetDomainProof(nil, key); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a missing context read proof", err)
	}
}

// A DNS challenge accepts the longest domain whose TXT owner fits 254
// octets, and a saved record that no longer validates is a conflict even
// under the same key.
func TestDomainChallengeOwnerBoundAndSavedRecord(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	domain := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("c", 46) + ".com"
	f := newDomainFlow(t, false)
	f.claims.view.DomainClaim.Domain = domain
	if _, err := f.service.ChallengeDomain(t.Context(), f.challengeRequest(t)); err != nil {
		t.Fatal("a 242-byte domain's DNS challenge was refused", err)
	}
	f = newDomainFlow(t, false)
	f.store.replace = func(r sso.ChallengeRecord) sso.ChallengeRecord { r.NetworkDigest = "not-a-digest"; return r }
	if _, err := f.service.ChallengeDomain(t.Context(), f.challengeRequest(t)); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("an invalid saved challenge was returned", err)
	}
}
