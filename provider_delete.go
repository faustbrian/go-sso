package sso

import "github.com/faustbrian/go-organization"

// ProviderDeleteRequest selects one exact provider revision for ordinary
// administration. It contains no organization, actor, idempotency key or
// recovery information. The bound owner must authorize the current provider
// before establishing local denial or returning a retained result.
type ProviderDeleteRequest struct {
	ProviderID      string
	ExpectedVersion uint64
}

// Validate checks only request shape. The owner must compare ExpectedVersion
// with its current revision and prevent overflow when applying a successor.
func (r ProviderDeleteRequest) Validate() error {
	if !providerClaimName(r.ProviderID) || r.ExpectedVersion == 0 {
		return ErrInvalidInput
	}
	return nil
}

// ProviderDeleteResult reports the exact provider deletion cascade. Admission
// denies local provider authority; a pending or unknown observation does not
// establish cleanup. Only the owning reconciler can establish deletion.
type ProviderDeleteResult struct {
	Cascade organization.LifecycleCascadeResult
}
