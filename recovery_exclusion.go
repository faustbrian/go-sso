package sso

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// RecoveryExclusionSpec binds one named administrator to the original SSO
// policy revision and exact TOTP factor enrollment and authority revisions.
// All revisions are positive. Tenant, organization and user IDs use the
// provider metadata profile's exact 1–128 printable ASCII byte bounds;
// FactorID uses identity's canonical nonzero random128 command ID profile.
type RecoveryExclusionSpec struct {
	TenantID               identity.TenantID
	OrganizationID         organization.ID
	UserID                 identity.UserID
	PolicyVersion          uint64
	FactorID               identity.CommandID
	EnrollmentVersion      uint64
	FactorAuthorityVersion uint64
}

// RecoveryExclusion is an immutable, storage-neutral recovery admission
// binding, not proof of administrator permission, confirmed enrollment or
// authentication. It grants no lease, fallback or sign-in authority and does
// not enable SSO enforcement. Its zero value is invalid; copies may be shared.
type RecoveryExclusion struct{ spec RecoveryExclusionSpec }

// NewRecoveryExclusion validates and snapshots the exact original binding
// without normalization, store reads or authority checks. Missing revisions,
// malformed scope IDs or a noncanonical factor ID return ErrInvalidInput.
func NewRecoveryExclusion(spec RecoveryExclusionSpec) (RecoveryExclusion, error) {
	for _, id := range []string{string(spec.TenantID), string(spec.OrganizationID), string(spec.UserID)} {
		if !providerClaimName(id) {
			return RecoveryExclusion{}, ErrInvalidInput
		}
	}
	if spec.PolicyVersion == 0 || spec.EnrollmentVersion == 0 || spec.FactorAuthorityVersion == 0 {
		return RecoveryExclusion{}, ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(spec.FactorID)); err != nil {
		return RecoveryExclusion{}, ErrInvalidInput
	}
	return RecoveryExclusion{spec: spec}, nil
}

// Spec returns a detached scalar binding for explicit trusted composition.
// It does not establish current policy, permission or factor state. The zero
// exclusion returns ErrInvalidInput rather than selecting a recovery path.
func (e RecoveryExclusion) Spec() (RecoveryExclusionSpec, error) {
	if e.spec.PolicyVersion == 0 {
		return RecoveryExclusionSpec{}, ErrInvalidInput
	}
	return e.spec, nil
}

func (RecoveryExclusion) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.RecoveryExclusion(redacted)"))
}

func (RecoveryExclusion) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (RecoveryExclusion) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
