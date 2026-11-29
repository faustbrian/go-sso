package sso

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// EnforcementMode is a closed SSO policy metadata value with exact names
// disabled and required. A zero value has no mode. Representing a mode does
// not enforce sign-in, select recovery exceptions or deny passwords.
type EnforcementMode struct{ name string }

// ParseEnforcementMode validates an exact mode without trimming, normalizing,
// or interpreting unknown input as disabled.
func ParseEnforcementMode(name string) (EnforcementMode, error) {
	if name != "disabled" && name != "required" {
		return EnforcementMode{}, ErrInvalidInput
	}
	return EnforcementMode{name: name}, nil
}

// Name returns the canonical mode name, or an empty string for the zero value.
func (m EnforcementMode) Name() string { return m.name }

// EnforcementPolicySpec identifies one organization's policy revision. The
// exact printable tenant and organization IDs use the provider metadata
// profile's 1–128 byte bounds. The version is independent of any provider or
// authorizer revision and does not establish current permission.
type EnforcementPolicySpec struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	Version        uint64
	Mode           EnforcementMode
}

// EnforcementPolicy is an immutable, storage-neutral policy observation.
// Constructing it does not read a store, prove current ownership or grant
// sign-in authority. Its zero value is invalid.
type EnforcementPolicy struct{ spec EnforcementPolicySpec }

// NewEnforcementPolicy validates an exact organization policy observation.
// An absent policy, zero revision or unsupported mode produces no snapshot.
func NewEnforcementPolicy(spec EnforcementPolicySpec) (EnforcementPolicy, error) {
	if !providerClaimName(string(spec.TenantID)) || !providerClaimName(string(spec.OrganizationID)) ||
		spec.Version == 0 {
		return EnforcementPolicy{}, ErrInvalidInput
	}
	if _, err := ParseEnforcementMode(spec.Mode.name); err != nil {
		return EnforcementPolicy{}, ErrInvalidInput
	}
	return EnforcementPolicy{spec: spec}, nil
}

// Spec returns a detached observation; it does not establish that it is current.
func (p EnforcementPolicy) Spec() (EnforcementPolicySpec, error) {
	if p.spec.Version == 0 {
		return EnforcementPolicySpec{}, ErrInvalidInput
	}
	return p.spec, nil
}

func (EnforcementPolicy) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.EnforcementPolicy(redacted)"))
}

func (EnforcementPolicy) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementPolicy) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
