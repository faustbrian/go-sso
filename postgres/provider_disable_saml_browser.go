package postgres

import (
	"context"

	"github.com/faustbrian/go-sso"
)

// ProviderDisableSAML selects only the existing SAML native disable owner
// through the original cookie/CSRF service. Every call, including canonical
// recovery, requires current fresh org:sso-write authority. Preserve the exact
// provider, version, reason and drain/revoke disposition on repeat; no caller
// idempotency key or command ID is accepted. Current signer or IdP usability is
// not required to stop new sign-ins. Installed credentials and domain proof
// remain intact; this does not complete active transactions or expose a retry
// that starts a fresh attempt after failure. The original constructor and
// existing SAML protocol/login-transaction migrations are required.
func (s *ProviderDisableBrowserService) ProviderDisableSAML(ctx context.Context, r sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	out, err := s.providerDisableSAMLNative(ctx, r)
	return out, sso.ProviderDisableV1Error(err)
}

// providerDisableSAMLNative is ProviderDisableSAML before its error is mapped onto the v1 variant.
func (s *ProviderDisableBrowserService) providerDisableSAMLNative(ctx context.Context, r sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	if s == nil || s.provider == nil {
		return sso.ProviderDisableResult{}, sso.ErrInvalidInput
	}
	return s.provider.ProviderDisableSAML(ctx, r)
}
