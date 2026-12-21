package sso

import (
	"fmt"
	"log/slog"
	"time"
)

// OAuthRoleSnapshotPolicySpec is trusted consumer configuration for an already
// authenticated identity endpoint that attests the snapshot time of its role-
// bearing response. EndpointContractID and SnapshotClaim use 1..128 printable
// ASCII bytes. The claim is an exact top-level key, even when it contains dots;
// it is not a path. MaximumAge is explicitly 1..20 whole seconds, never defaulted.
// Selecting this contract does not authenticate an endpoint or its claims.
type OAuthRoleSnapshotPolicySpec struct {
	EndpointContractID string
	SnapshotClaim      string
	MaximumAge         time.Duration
}

// OAuthRoleSnapshotPolicy is an immutable comparable optional selection. Zero
// disables this profile; a selected value can only be constructed explicitly.
// The consumer owns the endpoint guarantee, current configuration, wire
// validation and role policy. No ID-token issuance/authentication time or local
// callback observation may be substituted for the provider's role snapshot.
type OAuthRoleSnapshotPolicy struct{ spec OAuthRoleSnapshotPolicySpec }

// NewOAuthRoleSnapshotPolicy preserves the exact declared endpoint contract and
// claim name, rejecting partial/zero selections and fractional/implicit ages.
func NewOAuthRoleSnapshotPolicy(spec OAuthRoleSnapshotPolicySpec) (OAuthRoleSnapshotPolicy, error) {
	if !providerClaimName(spec.EndpointContractID) || !providerClaimName(spec.SnapshotClaim) ||
		spec.MaximumAge < time.Second || spec.MaximumAge > 20*time.Second || spec.MaximumAge%time.Second != 0 {
		return OAuthRoleSnapshotPolicy{}, ErrInvalidInput
	}
	return OAuthRoleSnapshotPolicy{spec: spec}, nil
}

// Enabled distinguishes explicit selection from the backward-compatible zero.
func (p OAuthRoleSnapshotPolicy) Enabled() bool { return p.spec.EndpointContractID != "" }

// IsZero supports omitzero on the containing proof spec, preserving the exact
// legacy JSON shape without invoking the refused selected-policy marshaler.
func (p OAuthRoleSnapshotPolicy) IsZero() bool { return p == (OAuthRoleSnapshotPolicy{}) }

// Spec returns the exact scalar configuration. Zero returns ErrInvalidInput.
func (p OAuthRoleSnapshotPolicy) Spec() (OAuthRoleSnapshotPolicySpec, error) {
	if !p.Enabled() {
		return OAuthRoleSnapshotPolicySpec{}, ErrInvalidInput
	}
	return p.spec, nil
}

func (OAuthRoleSnapshotPolicy) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.OAuthRoleSnapshotPolicy(redacted)"))
}
func (OAuthRoleSnapshotPolicy) LogValue() slog.Value {
	return slog.StringValue("sso.OAuthRoleSnapshotPolicy(redacted)")
}
func (OAuthRoleSnapshotPolicy) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OAuthRoleSnapshotPolicy) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (OAuthRoleSnapshotPolicySpec) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.OAuthRoleSnapshotPolicySpec(redacted)"))
}
func (OAuthRoleSnapshotPolicySpec) LogValue() slog.Value {
	return slog.StringValue("sso.OAuthRoleSnapshotPolicySpec(redacted)")
}
func (OAuthRoleSnapshotPolicySpec) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (OAuthRoleSnapshotPolicySpec) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
