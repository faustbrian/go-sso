package sso_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// UserInfo claim names follow the bounded projection grammar, and a zero
// policy has no spec but leaves issuer and mapping checks open; a selected
// policy whose claims are all mapped validates.
func TestOIDCUserInfoPolicyBoundaries(t *testing.T) {
	for _, name := range []string{"", strings.Repeat("a", 129), "1email", "e!mail"} {
		if _, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{name}}); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("an invalid claim name was accepted", name, err)
		}
	}
	var zero sso.OIDCUserInfoPolicy
	if _, err := zero.Spec(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero policy returned a spec", err)
	}
	if zero.ValidateIssuer("https://issuer.example") != nil || zero.ValidateMapping(sso.AttributeMappingSpec{}) != nil {
		t.Fatal("a zero policy constrained the issuer or mapping")
	}
	one, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email", "name"}})
	if err != nil {
		t.Fatal(err)
	}
	same, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email", "name"}})
	if err != nil {
		t.Fatal(err)
	}
	reordered, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"name", "email"}})
	if err != nil {
		t.Fatal(err)
	}
	if !one.Equal(same) || one.Equal(reordered) || one.Equal(zero) {
		t.Fatal("policy equality did not follow the exact selection and order")
	}
	if err := one.ValidateMapping(sso.AttributeMappingSpec{EmailClaim: "email", DisplayNameClaim: "name"}); err != nil {
		t.Fatal("a fully mapped selection was refused", err)
	}
}

// A zero role-snapshot policy has no spec, and evidence needs a policy that
// selects role snapshots and a valid organization, subject and mapping.
func TestOAuthRoleSnapshotEvidenceRefusals(t *testing.T) {
	if _, err := (sso.OAuthRoleSnapshotPolicy{}).Spec(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero role-snapshot policy returned a spec", err)
	}
	_, spec := roleSnapshotFixture(t)
	unselected := spec
	unselected.Policy = oauthRegistration(t).IdentityProofPolicy
	for name, candidate := range map[string]sso.OAuthRoleSnapshotEvidenceSpec{
		"policy without snapshots": unselected,
		"empty subject":            func() sso.OAuthRoleSnapshotEvidenceSpec { c := spec; c.ProviderSubject = ""; return c }(),
		"zero mapping version":     func() sso.OAuthRoleSnapshotEvidenceSpec { c := spec; c.MappingVersion = 0; return c }(),
	} {
		if _, err := sso.NewOAuthRoleSnapshotEvidence(candidate); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("evidence with", name, "was built", err)
		}
	}
	if err := (sso.ProtocolAssertion{}).ValidateOAuthRoleSnapshotAt(spec.Policy, spec.ObservedAt); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an invalid assertion passed the role-snapshot check", err)
	}
	a, err := sso.NewProtocolAssertion(protocolAssertionInput())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ValidateOAuthRoleSnapshotAt(sso.IdentityProofPolicy{}, spec.ObservedAt); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero proof policy passed the role-snapshot check", err)
	}
}

// Counters read zero for a nil counter set or an unsupported dimension, and
// a request without a supported method projects as unclassified.
func TestDomainObservationCountersBoundaries(t *testing.T) {
	var missing *sso.DomainObservationCounters
	if missing.Count(sso.DomainProofDNS, sso.DomainResultMatch) != 0 {
		t.Fatal("a nil counter set counted")
	}
	counters := &sso.DomainObservationCounters{}
	if counters.Count(sso.DomainProofMethodInvalid, sso.DomainResultMatch) != 0 {
		t.Fatal("an unsupported method counted")
	}
	if method, result := sso.ProjectDomainObservationResult(sso.DomainProofRequest{}, sso.DomainProofObservation{}, nil); method != sso.DomainProofMethodInvalid || result != sso.DomainResultUnclassified {
		t.Fatal("a request without a method was classified", method, result)
	}
}

// Domain sets of different sizes are never the same.
func TestSameEnforcementDomainsSizes(t *testing.T) {
	if sso.SameEnforcementDomains([]string{"a.example"}, []string{"a.example", "b.example"}) {
		t.Fatal("domain sets of different sizes matched")
	}
}

// Snapshot, apply results and checkpoints all refuse an invalid batch.
func TestDirectoryRefusesAnInvalidBatch(t *testing.T) {
	batch := directoryBatch(t)
	invalid := batch
	invalid.TenantID = ""
	if _, err := invalid.Snapshot(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an invalid batch was snapshotted", err)
	}
	receipts := []sso.Completion{directoryReceipt("AQEBAQEBAQEBAQEBAQEBAQ", identity.CommitOutcomeCommitted), directoryReceipt("AgICAgICAgICAgICAgICAg", identity.CommitOutcomeCommitted)}
	if _, err := sso.NewDirectoryApplyResult(invalid, receipts); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an invalid batch produced a result", err)
	}
	result, err := sso.NewDirectoryApplyResult(batch, receipts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := result.NextCheckpoint(invalid); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an invalid batch produced a checkpoint", err)
	}
}

// A receipt whose outcome is outside the known set does not settle a batch.
func TestDirectoryRefusesAnUnknownOutcome(t *testing.T) {
	batch := directoryBatch(t)
	receipts := []sso.Completion{directoryReceipt("AQEBAQEBAQEBAQEBAQEBAQ", identity.CommitOutcomeCommitted), directoryReceipt("AgICAgICAgICAgICAgICAg", identity.CommitOutcome(99))}
	if _, err := sso.NewDirectoryApplyResult(batch, receipts); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an unknown outcome settled the batch", err)
	}
}

// An unparseable snapshot is refused even when every cutoff sits in year one,
// inside the snapshot window the zero instant would open.
func TestOAuthRoleSnapshotEvidenceRefusesAnUnparseableSnapshotNearTheZeroInstant(t *testing.T) {
	_, spec := roleSnapshotFixture(t)
	first := time.Time{}.Add(time.Second)
	spec.ObservedAt, spec.ValidUntil, spec.ResourceValidUntil, spec.CallbackValidUntil = first, first.Add(2*time.Second), first.Add(3*time.Second), first.Add(3*time.Second)
	for _, snapshot := range []string{"", "x", "0"} {
		spec.SnapshotUnixSeconds = snapshot
		if _, err := sso.NewOAuthRoleSnapshotEvidence(spec); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("snapshot %q near the zero instant was accepted: %v", snapshot, err)
		}
	}
}
