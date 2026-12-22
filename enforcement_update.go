package sso

import (
	"fmt"
	"log/slog"
	"math"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// EnforcementUpdateRequest is the storage-neutral identity.sso.enforcement.update
// transition for one organization policy revision. Required mode selects exactly
// one explicit provider and one canonical verified domain; disabled mode selects
// neither. Recovery exclusions are never caller-supplied: the adapter derives
// them from current recovery readiness, because a caller-supplied list could
// exempt any administrator from enforcement. Preserve every field and the key across
// retries; there is no caller-selected command ID. Validation performs no I/O,
// authorization, domain-proof read or provider lookup.
type EnforcementUpdateRequest struct {
	TenantID        identity.TenantID
	OrganizationID  organization.ID
	ExpectedVersion uint64
	Mode            EnforcementMode
	ProviderID      ProviderID
	Domain          string
	IdempotencyKey  identity.IdempotencyKey
}

// Validate checks the closed transition shape. Scope IDs and the provider ID
// use the 1–128 printable ASCII profile; the domain must already be canonical.
// Required mode needs a predecessor that leaves room for a later emergency
// disable. Every failure returns ErrInvalidInput without echoing input.
func (r EnforcementUpdateRequest) Validate() error {
	if !providerClaimName(string(r.TenantID)) || !providerClaimName(string(r.OrganizationID)) ||
		r.ExpectedVersion == 0 || r.ExpectedVersion == math.MaxUint64 ||
		r.IdempotencyKey == (identity.IdempotencyKey{}) {
		return ErrInvalidInput
	}
	switch r.Mode.Name() {
	case "required":
		// Activation consumes one revision and must leave one for a later
		// emergency disable, so a live recovery proof can always act.
		if r.ExpectedVersion >= math.MaxUint64-1 || !providerClaimName(string(r.ProviderID)) {
			return ErrInvalidInput
		}
		domain, err := organization.CanonicalDomain(r.Domain)
		if err != nil || domain != r.Domain {
			return ErrInvalidInput
		}
	case "disabled":
		if r.ProviderID != "" || r.Domain != "" {
			return ErrInvalidInput
		}
	default:
		return ErrInvalidInput
	}
	return nil
}

func (EnforcementUpdateRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.EnforcementUpdateRequest(redacted)"))
}
func (EnforcementUpdateRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementUpdateRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementUpdateRequest) LogValue() slog.Value {
	return slog.StringValue("sso.EnforcementUpdateRequest(redacted)")
}

// EnforcementUpdateResult carries the operation's sole receipt and, only on a
// committed success, the exact historical policy successor. Neither is current
// policy or sign-in authority. Unknown outcomes carry no policy projection.
type EnforcementUpdateResult struct {
	Policy  EnforcementPolicy
	Receipt identity.CommandResult
}

func (EnforcementUpdateResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.EnforcementUpdateResult(redacted)"))
}
func (EnforcementUpdateResult) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementUpdateResult) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementUpdateResult) LogValue() slog.Value {
	return slog.StringValue("sso.EnforcementUpdateResult(redacted)")
}
