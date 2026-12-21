package sso

// ValidateWithRoleSnapshot explicitly validates a disabled OAuth registration
// carrying the selected identity-endpoint snapshot contract. It authenticates
// no caller or provider, selects no role and performs no I/O.
func (r ProviderRegisterOauthRequest) ValidateWithRoleSnapshot() error {
	if r.validateCommand() != nil {
		return ErrInvalidInput
	}
	return r.ValidateConfigurationWithRoleSnapshot()
}

// ValidateConfigurationWithRoleSnapshot checks selected snapshot metadata and
// the ordinary endpoint/mapping/domain boundaries before native command
// custody. It ignores command, organization and idempotency fields.
func (r ProviderRegisterOauthRequest) ValidateConfigurationWithRoleSnapshot() error {
	policy, err := r.IdentityProofPolicy.SpecWithRoleSnapshot()
	if err != nil || !policy.RoleSnapshot.Enabled() || r.validateConfiguration(policy) != nil {
		return ErrInvalidInput
	}
	snapshot, err := policy.RoleSnapshot.Spec()
	if err != nil {
		return ErrInvalidInput
	}
	mapping, _ := r.Mapping.Spec()
	for _, name := range [...]string{mapping.SubjectClaim, mapping.EmailClaim, mapping.VerifiedEmailClaim, mapping.DisplayNameClaim} {
		if snapshot.SnapshotClaim == name {
			return ErrInvalidInput
		}
	}
	return nil
}
