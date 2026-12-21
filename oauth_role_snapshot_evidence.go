package sso

import (
	"fmt"
	"log/slog"
	"strconv"
	"time"

	organization "github.com/faustbrian/go-organization"
)

// OAuthRoleSnapshotEvidenceSpec binds provider-attested role snapshot metadata
// to the exact original OAuth proof policy, assertion scope and authority
// deadlines. SnapshotUnixSeconds is the original canonical unsigned decimal
// Unix-seconds number (1..253402300799), not a float, quoted JSON value, generic
// issuer assertion time or local callback time. The protocol adapter must first
// validate its wire type and authenticate the configured endpoint/response.
// ObservedAt is the trusted observation clock, never replacement snapshot data.
// ValidUntil is exclusive and cannot exceed snapshot+MaximumAge, the original
// resource proof cutoff, or the original reserved callback cutoff. No deadline
// is renewed or defaulted. This value contains no roles or token material.
type OAuthRoleSnapshotEvidenceSpec struct {
	Policy              IdentityProofPolicy
	Provenance          AttributeProvenance
	OrganizationID      organization.ID
	ProviderSubject     string
	MappingVersion      uint64
	SnapshotUnixSeconds string
	ObservedAt          time.Time
	ValidUntil          time.Time
	ResourceValidUntil  time.Time
	CallbackValidUntil  time.Time
}

// OAuthRoleSnapshotEvidence is an immutable comparable snapshot of declared
// authenticated identity-endpoint evidence. Zero is absent, not a fresh result.
// Construction checks shape/binding only and authenticates nothing. Copies are
// safe for concurrent reads and own no resources or role-selection authority.
type OAuthRoleSnapshotEvidence struct {
	spec  OAuthRoleSnapshotEvidenceSpec
	valid bool
}

// NewOAuthRoleSnapshotEvidence checks the selected policy/source, original
// canonical snapshot and every cutoff. Future and stale snapshots fail without
// clock-skew allowance. Validation does not establish a provider guarantee.
func NewOAuthRoleSnapshotEvidence(spec OAuthRoleSnapshotEvidenceSpec) (OAuthRoleSnapshotEvidence, error) {
	proof, err := spec.Policy.SpecWithRoleSnapshot()
	if err != nil || !proof.RoleSnapshot.Enabled() {
		return OAuthRoleSnapshotEvidence{}, ErrInvalidInput
	}
	if spec.Provenance.validate() != nil || spec.Provenance.Source != AttributeSourceOAuthIdentityEndpoint || spec.Provenance.Issuer != proof.Issuer {
		return OAuthRoleSnapshotEvidence{}, ErrInvalidInput
	}
	if !protocolAssertionOrganizationID(spec.OrganizationID) || !protocolAssertionText(spec.ProviderSubject, 1, 512) || spec.MappingVersion == 0 {
		return OAuthRoleSnapshotEvidence{}, ErrInvalidInput
	}
	policy, _ := proof.RoleSnapshot.Spec()
	snapshot, err := oauthRoleSnapshotTime(spec.SnapshotUnixSeconds)
	if err != nil || spec.ObservedAt.IsZero() || spec.ValidUntil.IsZero() || spec.ResourceValidUntil.IsZero() || spec.CallbackValidUntil.IsZero() {
		return OAuthRoleSnapshotEvidence{}, ErrInvalidInput
	}
	snapshotExpiry := snapshot.Add(policy.MaximumAge)
	if snapshot.After(spec.ObservedAt) || !spec.ObservedAt.Before(spec.ValidUntil) || !spec.ObservedAt.Before(snapshotExpiry) {
		return OAuthRoleSnapshotEvidence{}, ErrInvalidInput
	}
	if spec.ValidUntil.After(snapshotExpiry) || spec.ValidUntil.After(spec.ResourceValidUntil) || spec.ValidUntil.After(spec.CallbackValidUntil) {
		return OAuthRoleSnapshotEvidence{}, ErrInvalidInput
	}
	return OAuthRoleSnapshotEvidence{spec: spec, valid: true}, nil
}

// Spec returns a detached comparable copy of the exact evidence and selection.
// Zero returns ErrInvalidInput and no usable evidence.
func (e OAuthRoleSnapshotEvidence) Spec() (OAuthRoleSnapshotEvidenceSpec, error) {
	if !e.valid {
		return OAuthRoleSnapshotEvidenceSpec{}, ErrInvalidInput
	}
	return e.spec, nil
}

// SnapshotAt returns the original snapshot as an exact UTC whole-second instant.
// It never returns the local callback or observation time. Zero is invalid.
func (e OAuthRoleSnapshotEvidence) SnapshotAt() (time.Time, error) {
	if !e.valid {
		return time.Time{}, ErrInvalidInput
	}
	return oauthRoleSnapshotTime(e.spec.SnapshotUnixSeconds)
}

// ValidateAt rechecks exclusive freshness using the trusted current clock. Time
// cannot move before original observation and no original cutoff is extended.
func (e OAuthRoleSnapshotEvidence) ValidateAt(now time.Time) error {
	if !e.valid || now.IsZero() || now.Before(e.spec.ObservedAt) || !now.Before(e.spec.ValidUntil) {
		return ErrInvalidInput
	}
	return nil
}

func (e OAuthRoleSnapshotEvidence) matchesAssertion(a ProtocolAssertion) bool {
	if !e.valid || a.OIDCUserInfo.Enabled() || e.spec.Provenance.ProviderID != a.ProviderID ||
		e.spec.Provenance.ProviderProfileVersion != a.ProviderProfileVersion || e.spec.OrganizationID != a.OrganizationID ||
		e.spec.ProviderSubject != a.ProviderSubject || e.spec.MappingVersion != a.MappingVersion {
		return false
	}
	for _, attribute := range a.Attributes {
		if !attribute.valid || attribute.spec.Provenance != e.spec.Provenance {
			return false
		}
	}
	return true
}

// ValidateOAuthRoleSnapshotAt adds selected-policy evidence/freshness checks to
// Validate. Selected policy requires exact evidence. An unselected policy accepts
// only absent evidence and otherwise retains Validate's clock-free behavior.
// This check authenticates nothing and grants no role, session or persistence
// authority. The consuming owner must compare the retained current policy and
// original transaction/resource deadlines before applying its own role rules.
func (a ProtocolAssertion) ValidateOAuthRoleSnapshotAt(policy IdentityProofPolicy, now time.Time) error {
	if a.Validate() != nil {
		return ErrInvalidInput
	}
	proof, err := policy.SpecWithRoleSnapshot()
	if err != nil {
		return ErrInvalidInput
	}
	if !proof.RoleSnapshot.Enabled() {
		if a.RoleSnapshot != (OAuthRoleSnapshotEvidence{}) {
			return ErrInvalidInput
		}
		return nil
	}
	if !a.RoleSnapshot.valid || a.RoleSnapshot.spec.Policy != policy {
		return ErrInvalidInput
	}
	return a.RoleSnapshot.ValidateAt(now)
}

func oauthRoleSnapshotTime(raw string) (time.Time, error) {
	if len(raw) == 0 || len(raw) > 12 || len(raw) > 1 && raw[0] == '0' {
		return time.Time{}, ErrInvalidInput
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return time.Time{}, ErrInvalidInput
		}
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seconds <= 0 || seconds > 253402300799 {
		return time.Time{}, ErrInvalidInput
	}
	return time.Unix(seconds, 0).UTC(), nil
}

func (OAuthRoleSnapshotEvidence) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.OAuthRoleSnapshotEvidence(redacted)"))
}
func (OAuthRoleSnapshotEvidence) LogValue() slog.Value {
	return slog.StringValue("sso.OAuthRoleSnapshotEvidence(redacted)")
}
func (OAuthRoleSnapshotEvidence) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OAuthRoleSnapshotEvidence) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (OAuthRoleSnapshotEvidenceSpec) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.OAuthRoleSnapshotEvidenceSpec(redacted)"))
}
func (OAuthRoleSnapshotEvidenceSpec) LogValue() slog.Value {
	return slog.StringValue("sso.OAuthRoleSnapshotEvidenceSpec(redacted)")
}
func (OAuthRoleSnapshotEvidenceSpec) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (OAuthRoleSnapshotEvidenceSpec) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
