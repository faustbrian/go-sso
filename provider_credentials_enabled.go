package sso

// NewEnabledNoCredentialOverlapPolicy explicitly selects immediate credential
// replacement on an already-enabled provider, with no usable predecessor or
// grace period. It does not enable a provider or establish current ownership,
// authorization, provider version, installed credential generation or readiness.
// Those checks and atomic cutover remain the original native owner's duty.
//
// Only an explicitly aware consumer may accept this selection through
// ValidateForEnabledProvider. The existing Validate method deliberately rejects
// it. Construction performs no I/O, exposes no credential and changes no state;
// copies are immutable and safe for concurrent reads. Zero selects nothing.
func NewEnabledNoCredentialOverlapPolicy() CredentialOverlapPolicy {
	return CredentialOverlapPolicy{enabledNoOverlap: true}
}

// ValidateForEnabledProvider accepts only the explicit enabled no-overlap
// profile, rejecting zero and the original disabled selection with
// ErrInvalidInput. This is shape validation, not current provider or credential
// authority. An aware native owner must independently check the exact original
// provider version, next installed generation, scoped encrypted ingress and
// authorization before committing effects. It performs no I/O or mutation.
func (p CredentialOverlapPolicy) ValidateForEnabledProvider() error {
	if !p.enabledNoOverlap || p.noOverlap {
		return ErrInvalidInput
	}
	return nil
}
