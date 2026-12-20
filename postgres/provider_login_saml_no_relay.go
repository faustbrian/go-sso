package postgres

import (
	"context"
	"crypto/hmac"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

// The original start command is already globally unique. Its XML echo is only
// a bounded index hint; this projection shares the ordinary authenticated row
// decoder and cannot establish browser, provider, signature or replay authority.
const providerSAMLNoRelayCallbackLookupSQL = `SELECT l.tenant_id,l.organization_id,l.provider_id,
 l.provider_version::text,l.credential_generation::text,l.mapping_version::text,
 l.start_command_id,l.callback_command_id,l.protocol,l.state_key_version,l.state_digest,
 l.pkce_key_version,l.pkce_commitment,l.binding_envelope,l.issued_at,l.expires_at,
 l.completed_at,statement_timestamp()
 FROM sso_providers.login_transactions l
 WHERE l.tenant_id=$1 AND l.start_command_id=$2 AND l.protocol='saml'
 LIMIT 2`

func (s *ProviderLoginService) lookupSAMLCallbackRequest(ctx context.Context, r SAMLSigninCallbackRequest) (providerLoginCallbackLookup, error) {
	deny := func() (providerLoginCallbackLookup, error) {
		return providerLoginCallbackLookup{}, sso.ErrForbidden
	}
	if s == nil || s.saml == nil || ctx == nil {
		return deny()
	}
	configured, selected := s.saml.profiles[r.ProviderID]
	if !selected {
		return deny()
	}
	if !configured.OmitRelayState {
		return s.lookupProviderSAMLLoginCallback(ctx, r.RelayState)
	}
	if r.RelayState != "" || s.router == nil || s.router.pool == nil || s.router.pool.Raw() == nil || !s.payload.readyFor(providerProtocolSAML) {
		return deny()
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	hint, err := saml.UnverifiedPOSTResponseRequestID(ctx, r.SAMLResponse)
	if err != nil {
		return providerLoginCallbackLookup{}, providerError(ctx, sso.ErrForbidden)
	}
	value, prefixed := strings.CutPrefix(hint, "_")
	command, err := identity.ParseCommandID(value)
	if !prefixed || err != nil {
		return deny()
	}
	rows, err := s.router.pool.Raw().Query(ctx, providerSAMLNoRelayCallbackLookupSQL, string(s.config.TenantID), string(command))
	if err != nil {
		return providerLoginCallbackLookup{}, storeError(ctx, err)
	}
	found, err := s.readProviderLoginCallbackRows(ctx, rows, "", providerProtocolSAML)
	if err != nil {
		return providerLoginCallbackLookup{}, err
	}
	if found.Row.StartCommandID != command || found.Row.ProviderID != string(r.ProviderID) || !s.matchesSAMLCallbackRelay(found, r) {
		clear(found.Binding.Proof)
		return deny()
	}
	return found, nil
}

func (s *ProviderLoginService) matchesSAMLCallbackRelay(found providerLoginCallbackLookup, r SAMLSigninCallbackRequest) bool {
	if s == nil || s.saml == nil {
		return false
	}
	configured, selected := s.saml.profiles[r.ProviderID]
	if !selected || configured.OmitRelayState != found.Binding.Metadata.Input.SAMLOmitRelayState {
		return false
	}
	if configured.OmitRelayState {
		return r.RelayState == ""
	}
	return len(r.RelayState) == 43 && hmac.Equal([]byte(r.RelayState), []byte(found.Binding.Metadata.Public.State))
}
