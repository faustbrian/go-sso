package postgres

import "github.com/faustbrian/go-sso"

// WithProviderRegistryMetadata returns an immutable copy whose existing
// ProviderGet and ProviderList read each provider's persisted protocol. Install
// ProviderProtocolMigrationSource and, when SAML rows exist,
// ProviderSAMLProtocolMigrationSource first. It performs no I/O, opens no
// credential/configuration envelopes and selects no protocol mutation profile.
//
// Every read retains the original bearer authentication, current organization
// authority and org:sso-read policy checks. Provider IDs/cursors convey no
// authority. Enforcement metadata remains separately selected; existing browser
// metadata and the legacy static-only projection are unchanged. The caller
// retains the original service's pool/dependency lifetimes. Nil/zero services
// return ErrInvalidInput; copies are safe for concurrent calls.
func (s *ProviderService) WithProviderRegistryMetadata() (*ProviderService, error) {
	if s == nil || s.pool == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.registryReadMetadata = true
	return &selected, nil
}
