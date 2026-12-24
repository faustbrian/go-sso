package postgres

import (
	"context"

	"github.com/faustbrian/go-sso"
)

// ProviderRegisterOauthWithRoleSnapshot explicitly registers disabled metadata
// carrying the selected identity-endpoint snapshot contract. It requires the
// existing WithOAuthRegistration owner and uses its original administration,
// coordinator, audit and outbox transaction. It opens no credentials, performs
// no provider I/O and creates no membership, role grant or route. Ordinary
// ProviderRegisterOauth continues to reject selected snapshot policy.
func (s *ProviderService) ProviderRegisterOauthWithRoleSnapshot(ctx context.Context, r sso.ProviderRegisterOauthRequest) (sso.ProviderRegisterOauthResult, error) {
	out, err := s.providerRegisterOauthWithRoleSnapshotNative(ctx, r)
	return out, sso.ProviderRegisterOauthV1Error(err)
}

// providerRegisterOauthWithRoleSnapshotNative is ProviderRegisterOauthWithRoleSnapshot before its error is mapped onto the v1 variant.
func (s *ProviderService) providerRegisterOauthWithRoleSnapshotNative(ctx context.Context, r sso.ProviderRegisterOauthRequest) (sso.ProviderRegisterOauthResult, error) {
	if s == nil || ctx == nil || r.ValidateWithRoleSnapshot() != nil {
		return sso.ProviderRegisterOauthResult{}, sso.ErrInvalidInput
	}
	proof, _ := r.IdentityProofPolicy.SpecWithRoleSnapshot()
	return s.registerOAuthProvider(ctx, r, proof)
}
