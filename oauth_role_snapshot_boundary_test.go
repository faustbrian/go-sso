package sso_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func TestOAuthRoleSnapshotLegacyProofJSONIsByteIdentical(t *testing.T) {
	proof, err := oauthRegistration(t).IdentityProofPolicy.Spec()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(struct{ Proof sso.IdentityProofPolicySpec }{Proof: proof})
	want := `{"Proof":{"Version":4,"Issuer":"https://login.example/Case.Exact","SubjectKind":1,"EmailVerification":2}}`
	if err != nil || string(encoded) != want {
		t.Fatalf("legacy Proof JSON changed: %s (%v)", encoded, err)
	}
}

func TestOAuthRoleSnapshotLegacyConsumersRejectSelectedPolicy(t *testing.T) {
	_, evidence := roleSnapshotFixture(t)
	if got, err := evidence.Policy.Spec(); err != sso.ErrInvalidInput || got != (sso.IdentityProofPolicySpec{}) {
		t.Fatal("legacy policy projection silently accepted selected snapshot policy", err)
	}
	aware, err := evidence.Policy.SpecWithRoleSnapshot()
	if err != nil || !aware.RoleSnapshot.Enabled() {
		t.Fatal("explicit snapshot-aware projection lost the selection", err)
	}
	if _, err := (sso.IdentityProofPolicy{}).SpecWithRoleSnapshot(); err != sso.ErrInvalidInput {
		t.Fatal("snapshot-aware projection accepted zero proof policy", err)
	}
	request := oauthRegistration(t)
	request.IdentityProofPolicy = evidence.Policy
	if request.ValidateConfiguration() != sso.ErrInvalidInput || request.Validate() != sso.ErrInvalidInput {
		t.Fatal("legacy registration accepted unsupported selected snapshot policy")
	}
	// An explicitly selected projection must not become an implicit JSON codec.
	selection, _ := sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{EndpointContractID: "ordinary-snapshot-v1", SnapshotClaim: "roles_updated_at", MaximumAge: time.Second})
	if _, err := json.Marshal(sso.IdentityProofPolicySpec{RoleSnapshot: selection}); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("selected policy was implicitly serialized", err)
	}
}

func TestOAuthRoleSnapshotRequiresPositiveUnixSeconds(t *testing.T) {
	_, spec := roleSnapshotFixture(t)
	spec.SnapshotUnixSeconds = "0"
	spec.ObservedAt = time.Unix(1, 0).UTC()
	spec.ValidUntil = time.Unix(2, 0).UTC()
	spec.ResourceValidUntil = spec.ValidUntil
	spec.CallbackValidUntil = spec.ValidUntil
	if _, err := sso.NewOAuthRoleSnapshotEvidence(spec); err != sso.ErrInvalidInput {
		t.Fatal("zero Unix timestamp was admitted", err)
	}
	spec.SnapshotUnixSeconds = "1"
	evidence, err := sso.NewOAuthRoleSnapshotEvidence(spec)
	if err != nil {
		t.Fatal("first positive Unix second was rejected", err)
	}
	if snapshot, err := evidence.SnapshotAt(); err != nil || snapshot != time.Unix(1, 0).UTC() {
		t.Fatal("positive Unix second changed", err)
	}
}

func TestOAuthRoleSnapshotEvidenceEnforcesSnapshotAgeWithoutDeadlineSubstitution(t *testing.T) {
	_, spec := roleSnapshotFixture(t)
	snapshot := spec.ObservedAt.Add(-2 * time.Second)
	spec.ResourceValidUntil = spec.ObservedAt.Add(time.Minute)
	spec.CallbackValidUntil = spec.ResourceValidUntil
	spec.ValidUntil = snapshot.Add(20 * time.Second)
	evidence, err := sso.NewOAuthRoleSnapshotEvidence(spec)
	if err != nil || evidence.ValidateAt(spec.ValidUntil.Add(-time.Nanosecond)) != nil || evidence.ValidateAt(spec.ValidUntil) != sso.ErrInvalidInput {
		t.Fatal("exact snapshot age boundary was not exclusive", err)
	}
	spec.ValidUntil = spec.ValidUntil.Add(time.Nanosecond)
	if _, err := sso.NewOAuthRoleSnapshotEvidence(spec); err != sso.ErrInvalidInput {
		t.Fatal("later resource/callback deadlines extended provider snapshot age", err)
	}
	if evidence.ValidateAt(spec.ObservedAt.Add(-time.Nanosecond)) != sso.ErrInvalidInput {
		t.Fatal("clock reversal re-admitted snapshot evidence")
	}
	zero := sso.OAuthRoleSnapshotEvidence{}
	if _, err := zero.Spec(); err != sso.ErrInvalidInput {
		t.Fatal("zero evidence projected a usable snapshot")
	}
	if _, err := zero.SnapshotAt(); err != sso.ErrInvalidInput || zero.ValidateAt(spec.ObservedAt) != sso.ErrInvalidInput {
		t.Fatal("zero evidence became fresh")
	}
}

func TestOAuthRoleSnapshotRequiresExactPolicyAndAttributeOrigin(t *testing.T) {
	a, spec := roleSnapshotFixture(t)
	a.RoleSnapshot, _ = sso.NewOAuthRoleSnapshotEvidence(spec)
	changed, _ := spec.Policy.SpecWithRoleSnapshot()
	changed.Version++
	other, err := sso.NewIdentityProofPolicy(changed)
	if err != nil || a.ValidateOAuthRoleSnapshotAt(other, spec.ObservedAt) != sso.ErrInvalidInput {
		t.Fatal("snapshot evidence acquired another proof-policy version", err)
	}
	value := "ordinary-member"
	attribute := sso.VerifiedAttributeSpec{Name: "role", Presence: sso.AttributeValue, StringValue: &value, Verified: true, Authoritative: true, Provenance: spec.Provenance}
	claim, err := sso.NewVerifiedAttribute(attribute)
	if err != nil {
		t.Fatal(err)
	}
	a.Attributes = []sso.VerifiedAttribute{claim}
	if a.Validate() != nil {
		t.Fatal("matching endpoint attribute was not preserved")
	}
	attribute.Provenance.Source = sso.AttributeSourceOIDCIDToken
	claim, err = sso.NewVerifiedAttribute(attribute)
	if err != nil {
		t.Fatal(err)
	}
	a.Attributes[0] = claim
	if a.Validate() != sso.ErrInvalidInput {
		t.Fatal("endpoint snapshot was relabelled as ID-token evidence")
	}
	a.Attributes = nil
	a.OIDCUserInfo, err = sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://login.example/userinfo", Method: "GET", Claims: []string{"email"}})
	if err != nil || a.Validate() != sso.ErrInvalidInput {
		t.Fatal("OAuth endpoint evidence was mixed with selected OIDC UserInfo", err)
	}
}
