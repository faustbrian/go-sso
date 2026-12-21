package sso_test

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func roleSnapshotFixture(t *testing.T) (sso.ProtocolAssertion, sso.OAuthRoleSnapshotEvidenceSpec) {
	t.Helper()
	selection, err := sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{EndpointContractID: "directory-role-snapshot-v1", SnapshotClaim: "roles_updated_at", MaximumAge: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	policySpec, _ := oauthRegistration(t).IdentityProofPolicy.Spec()
	policySpec.RoleSnapshot = selection
	policy, err := sso.NewIdentityProofPolicy(policySpec)
	if err != nil {
		t.Fatal(err)
	}
	a := protocolAssertionInput()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	return a, sso.OAuthRoleSnapshotEvidenceSpec{
		Policy:         policy,
		Provenance:     sso.AttributeProvenance{ProviderID: a.ProviderID, ProviderProfileVersion: a.ProviderProfileVersion, Issuer: policySpec.Issuer, Source: sso.AttributeSourceOAuthIdentityEndpoint},
		OrganizationID: a.OrganizationID, ProviderSubject: a.ProviderSubject, MappingVersion: a.MappingVersion,
		SnapshotUnixSeconds: strconv.FormatInt(now.Add(-2*time.Second).Unix(), 10),
		ObservedAt:          now, ValidUntil: now.Add(5 * time.Second), ResourceValidUntil: now.Add(10 * time.Second), CallbackValidUntil: now.Add(8 * time.Second),
	}
}

func TestOAuthRoleSnapshotPolicyIsExplicitComparableAndOptional(t *testing.T) {
	old := oauthRegistration(t).IdentityProofPolicy
	oldSpec, _ := old.Spec()
	if oldSpec.RoleSnapshot.Enabled() {
		t.Fatal("old OAuth proof profile enabled role snapshot trust")
	}
	for _, age := range []time.Duration{time.Second, 20 * time.Second} {
		spec := sso.OAuthRoleSnapshotPolicySpec{EndpointContractID: "Exact.Contract-v1", SnapshotClaim: "roles.updated_at", MaximumAge: age}
		selected, err := sso.NewOAuthRoleSnapshotPolicy(spec)
		if err != nil {
			t.Fatal(err)
		}
		got, err := selected.Spec()
		if err != nil || got != spec {
			t.Fatal("selection changed exact top-level claim name or explicit age", err)
		}
		oldSpec.RoleSnapshot = selected
		policy, err := sso.NewIdentityProofPolicy(oldSpec)
		if err != nil || !map[sso.IdentityProofPolicy]bool{policy: true}[policy] {
			t.Fatal("optional selection lost proof-policy comparability", err)
		}
	}
	for _, invalid := range []sso.OAuthRoleSnapshotPolicySpec{
		{}, {EndpointContractID: "contract", SnapshotClaim: "at"},
		{EndpointContractID: "contract", SnapshotClaim: "at", MaximumAge: 21 * time.Second},
		{EndpointContractID: "contract", SnapshotClaim: "at", MaximumAge: time.Second + time.Nanosecond},
		{EndpointContractID: "contract", SnapshotClaim: "at", MaximumAge: -time.Second},
		{EndpointContractID: "contract space", SnapshotClaim: "at", MaximumAge: time.Second},
		{EndpointContractID: strings.Repeat("a", 129), SnapshotClaim: "at", MaximumAge: time.Second},
		{EndpointContractID: "contract", SnapshotClaim: "claim space", MaximumAge: time.Second},
	} {
		if got, err := sso.NewOAuthRoleSnapshotPolicy(invalid); err != sso.ErrInvalidInput || got != (sso.OAuthRoleSnapshotPolicy{}) {
			t.Fatal("invalid snapshot policy produced usable trust selection", err)
		}
	}
}

func TestOAuthRoleSnapshotEvidenceBoundsOriginalSnapshotAndAuthority(t *testing.T) {
	a, spec := roleSnapshotFixture(t)
	evidence, err := sso.NewOAuthRoleSnapshotEvidence(spec)
	if err != nil {
		t.Fatal(err)
	}
	at, err := evidence.SnapshotAt()
	if err != nil || at.Location() != time.UTC || at.Nanosecond() != 0 || at.Unix() != spec.ObservedAt.Add(-2*time.Second).Unix() {
		t.Fatal("provider snapshot was replaced by callback observation time", err)
	}
	got, err := evidence.Spec()
	if err != nil || got != spec {
		t.Fatal("immutable evidence lost its original binding or deadlines", err)
	}
	got.ProviderSubject = "different"
	if next, _ := evidence.Spec(); next != spec {
		t.Fatal("evidence projection mutated retained subject binding")
	}
	a.RoleSnapshot = evidence
	assertion, err := sso.NewProtocolAssertion(a)
	if err != nil || assertion.ValidateOAuthRoleSnapshotAt(spec.Policy, spec.ObservedAt) != nil {
		t.Fatal("exact fresh evidence was not usable by the policy-aware check", err)
	}
	if assertion.ValidateOAuthRoleSnapshotAt(spec.Policy, spec.ValidUntil) != sso.ErrInvalidInput {
		t.Fatal("evidence remained usable at its exclusive cutoff")
	}
	for name, edit := range map[string]func(*sso.OAuthRoleSnapshotEvidenceSpec){
		"absent": func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.SnapshotUnixSeconds = "" },
		"future": func(s *sso.OAuthRoleSnapshotEvidenceSpec) {
			s.SnapshotUnixSeconds = strconv.FormatInt(s.ObservedAt.Add(time.Second).Unix(), 10)
		},
		"stale": func(s *sso.OAuthRoleSnapshotEvidenceSpec) {
			s.SnapshotUnixSeconds = strconv.FormatInt(s.ObservedAt.Add(-20*time.Second).Unix(), 10)
		},
		"fraction":            func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.SnapshotUnixSeconds += ".0" },
		"quoted number":       func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.SnapshotUnixSeconds = `"` + s.SnapshotUnixSeconds + `"` },
		"signed number":       func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.SnapshotUnixSeconds = "+" + s.SnapshotUnixSeconds },
		"calendar bound":      func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.SnapshotUnixSeconds = "999999999999" },
		"exponent":            func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.SnapshotUnixSeconds += "e0" },
		"leading zero":        func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.SnapshotUnixSeconds = "0" + s.SnapshotUnixSeconds },
		"future validity":     func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.ValidUntil = s.ObservedAt.Add(30 * time.Second) },
		"resource expiry":     func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.ResourceValidUntil = s.ValidUntil.Add(-time.Nanosecond) },
		"callback expiry":     func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.CallbackValidUntil = s.ValidUntil.Add(-time.Nanosecond) },
		"no authority cutoff": func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.ResourceValidUntil = time.Time{} },
		"ID token source":     func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.Provenance.Source = sso.AttributeSourceOIDCIDToken },
		"SAML source":         func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.Provenance.Source = sso.AttributeSourceSAMLAssertion },
		"other issuer":        func(s *sso.OAuthRoleSnapshotEvidenceSpec) { s.Provenance.Issuer = "https://different.example" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := spec
			edit(&invalid)
			if result, err := sso.NewOAuthRoleSnapshotEvidence(invalid); err != sso.ErrInvalidInput || result != (sso.OAuthRoleSnapshotEvidence{}) {
				t.Fatal("invalid evidence acquired a usable snapshot", err)
			}
		})
	}
}

func TestOAuthRoleSnapshotAssertionRejectsMissingAndChangedBindings(t *testing.T) {
	a, spec := roleSnapshotFixture(t)
	if a.Validate() != nil || a.ValidateOAuthRoleSnapshotAt(spec.Policy, spec.ObservedAt) != sso.ErrInvalidInput {
		t.Fatal("selected policy accepted absent evidence or changed legacy shape")
	}
	old := oauthRegistration(t).IdentityProofPolicy
	if a.ValidateOAuthRoleSnapshotAt(old, time.Time{}) != nil {
		t.Fatal("unselected OAuth policy acquired a new clock requirement")
	}
	a.RoleSnapshot, _ = sso.NewOAuthRoleSnapshotEvidence(spec)
	if a.ValidateOAuthRoleSnapshotAt(old, spec.ObservedAt) != sso.ErrInvalidInput {
		t.Fatal("unselected policy consumed endpoint role evidence")
	}
	for _, change := range []func(*sso.ProtocolAssertion){
		func(a *sso.ProtocolAssertion) { a.ProviderID = "other" },
		func(a *sso.ProtocolAssertion) { a.ProviderProfileVersion++ },
		func(a *sso.ProtocolAssertion) { a.MappingVersion++ },
		func(a *sso.ProtocolAssertion) { a.OrganizationID = "other" },
		func(a *sso.ProtocolAssertion) { a.ProviderSubject = "other" },
	} {
		changed := a
		change(&changed)
		if _, err := sso.NewProtocolAssertion(changed); err != sso.ErrInvalidInput {
			t.Fatal("evidence was rebound to a different assertion scope", err)
		}
	}
	if fmt.Sprint(a.RoleSnapshot) != "sso.OAuthRoleSnapshotEvidence(redacted)" {
		t.Fatal("snapshot evidence was not redacted")
	}
	if _, err := json.Marshal(a.RoleSnapshot); err == nil {
		t.Fatal("snapshot evidence allowed implicit persistence")
	}
}
