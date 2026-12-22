package sso

import (
	"fmt"
	"log/slog"
	"math"
	"slices"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// CommandID is the v1 128-bit command identity: 22 unpadded base64url
// characters, server-owned or mapped from an idempotency key.
type CommandID = identity.CommandID

const (
	maxEnforcementDomains    = 128
	maxEnforcementDomainSize = 253
	maxRecoveryExclusions    = 32
)

// EnforcementUpdateRequest is the v1 identity.sso.enforcement.update request.
// The tenant comes from the authenticated binding, never from the request.
//
// VerifiedDomains (1..128 canonical, unique) and RecoveryExclusions (0..32,
// unique, all for this organization) are declared, never trusted. The adapter
// derives both sets itself and refuses with ConflictError unless each declared
// set equals the derived set exactly, so a caller acknowledges the exclusions
// but can never choose them: a caller-chosen list could exempt any
// administrator from enforcement. The conflict never reveals which element
// differed. Required mode derives the activating administrator's exclusion;
// disabled mode derives none.
//
// CommandID is the command identity; IdempotencyKey is bound to it, so the
// same CommandID with another key is a conflict. Preserve every field across
// retries. Validation performs no I/O, authorization, proof read or routing.
type EnforcementUpdateRequest struct {
	CommandID          CommandID
	OrganizationID     organization.ID
	ExpectedVersion    uint64
	VerifiedDomains    []string
	Mode               EnforcementMode
	RecoveryExclusions []RecoveryExclusion
	IdempotencyKey     identity.IdempotencyKey
}

// Validate checks the closed v1 shape: a canonical command ID, a 1–128
// printable organization ID, a revision that leaves room for a successor
// (and, in required mode, for a later emergency disable), 1..128 unique
// canonical domains of at most 253 bytes, a closed mode, and 0..32 unique valid
// exclusions bound to this organization and one tenant. Every failure returns
// ErrInvalidInput without echoing input.
func (r EnforcementUpdateRequest) Validate() error {
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil ||
		!providerClaimName(string(r.OrganizationID)) || r.ExpectedVersion == 0 || r.ExpectedVersion == math.MaxUint64 ||
		r.IdempotencyKey == (identity.IdempotencyKey{}) {
		return ErrInvalidInput
	}
	switch r.Mode.Name() {
	case "required":
		// Activation consumes one revision and must leave one for a later
		// emergency disable, so a live recovery proof can always act.
		if r.ExpectedVersion >= math.MaxUint64-1 {
			return ErrInvalidInput
		}
	case "disabled":
	default:
		return ErrInvalidInput
	}
	if err := ValidateEnforcementDomains(r.VerifiedDomains); err != nil {
		return err
	}
	return validateRecoveryExclusions(r.OrganizationID, r.RecoveryExclusions)
}

// ValidateEnforcementDomains checks a declared enforcement domain set: 1..128
// unique canonical domains of at most 253 bytes. It performs no proof read.
func ValidateEnforcementDomains(domains []string) error {
	if len(domains) == 0 || len(domains) > maxEnforcementDomains {
		return ErrInvalidInput
	}
	seen := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		canonical, err := organization.CanonicalDomain(domain)
		if err != nil || canonical != domain || len(domain) > maxEnforcementDomainSize {
			return ErrInvalidInput
		}
		if _, duplicate := seen[domain]; duplicate {
			return ErrInvalidInput
		}
		seen[domain] = struct{}{}
	}
	return nil
}

func validateRecoveryExclusions(org organization.ID, exclusions []RecoveryExclusion) error {
	if len(exclusions) > maxRecoveryExclusions {
		return ErrInvalidInput
	}
	var tenant identity.TenantID
	seen := make(map[RecoveryExclusionSpec]struct{}, len(exclusions))
	for i, exclusion := range exclusions {
		spec, err := exclusion.Spec()
		if err != nil || spec.OrganizationID != org || i > 0 && spec.TenantID != tenant {
			return ErrInvalidInput
		}
		tenant = spec.TenantID
		if _, duplicate := seen[spec]; duplicate {
			return ErrInvalidInput
		}
		seen[spec] = struct{}{}
	}
	return nil
}

// SameEnforcementDomains reports whether two domain sets are equal regardless
// of order. Callers validate both sets first; it performs no canonicalization.
func SameEnforcementDomains(declared, derived []string) bool {
	if len(declared) != len(derived) {
		return false
	}
	a, b := slices.Clone(declared), slices.Clone(derived)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// SameRecoveryExclusions reports whether two exclusion sets bind exactly the
// same specs regardless of order. A zero exclusion never matches.
func SameRecoveryExclusions(declared, derived []RecoveryExclusion) bool {
	if len(declared) != len(derived) {
		return false
	}
	counts := make(map[RecoveryExclusionSpec]int, len(declared))
	for _, e := range declared {
		spec, err := e.Spec()
		if err != nil {
			return false
		}
		counts[spec]++
	}
	for _, e := range derived {
		spec, err := e.Spec()
		if err != nil || counts[spec] == 0 {
			return false
		}
		counts[spec]--
	}
	return true
}

func (EnforcementUpdateRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.EnforcementUpdateRequest(redacted)"))
}
func (EnforcementUpdateRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementUpdateRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementUpdateRequest) LogValue() slog.Value {
	return slog.StringValue("sso.EnforcementUpdateRequest(redacted)")
}

// EnforcementUpdateResult is the v1 identity.sso.enforcement.update result:
// the successor policy revision, its mode name, its verified domains and the
// command completion. Only a committed completion carries a revision; it is a
// historical outcome, not current policy or sign-in authority.
type EnforcementUpdateResult struct {
	PolicyVersion   uint64
	Mode            string
	VerifiedDomains []string
	Completion      Completion
}

func (EnforcementUpdateResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.EnforcementUpdateResult(redacted)"))
}
func (EnforcementUpdateResult) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementUpdateResult) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (EnforcementUpdateResult) LogValue() slog.Value {
	return slog.StringValue("sso.EnforcementUpdateResult(redacted)")
}
