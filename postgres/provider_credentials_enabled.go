package postgres

import (
	"github.com/faustbrian/go-sso"
)

const enabledCredentialCutoverProfile = "enabled-static-credentials-no-overlap-v1"

// Immediate cutover advances the exact enabled installation: provider version,
// re-sealed configuration and enablement proof, and the enabled credential
// generation move together, guarded by the predecessor version and generation.
const cutoverProviderCredentialSQL = `UPDATE sso_providers.providers SET metadata_version=$4::numeric,metadata_configuration_envelope=$5,metadata_mapping_version=$6::numeric,enablement_proof=$8,enablement_credential_generation=$9::numeric WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND metadata_version=$7::numeric AND enabled AND enablement_credential_generation=$10::numeric`

const providerCredentialsFenceSQL = `SELECT p.metadata_version::text,p.enabled,COALESCE(c.generation,0)::text FROM sso_providers.providers p LEFT JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 FOR UPDATE OF p`
const providerCredentialsCutoverFenceSQL = `SELECT p.metadata_version::text,p.enabled,COALESCE(c.generation,0)::text,COALESCE(p.enablement_credential_generation,0)::text FROM sso_providers.providers p LEFT JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 FOR UPDATE OF p`

// WithEnabledCredentialCutover returns a copy of the organization-bound
// credential service that is aware of sso.NewEnabledNoCredentialOverlapPolicy.
// The original service is unchanged and keeps rejecting that policy.
//
// On the copy, a request carrying the enabled policy replaces the installed
// credential of an already-enabled provider, an OIDC or OAuth 2.0 client secret
// or a SAML SP signing key, with no usable predecessor or grace period. SAML
// IdP trust is refused with sso.ErrInvalidInput. The provider version,
// credential generation, re-sealed configuration, re-sealed original domain
// proof, audit and outbox change atomically or not at all.
//
// After commit, sign-in starts, callbacks and credential borrows bound to the
// predecessor version or generation are refused. A deployment whose static
// login profile pins ProviderVersion and CredentialGeneration therefore has
// every start refused until it selects the committed successor: version+1 and
// generation+1. Select it only after a committed original or recovered result.
// Requests carrying the disabled policy keep their disabled-only behavior, and
// this copy cannot also select SAML metadata refresh.
//
// OAuth 2.0 grants stored before a cutover stay bound to the predecessor
// generation: refresh and revoke then fail for them, and their upstream tokens
// stay valid at the IdP until they expire. Revoke those grants before cutover.
//
// Selection performs no I/O and grants no authorization, enablement or
// readiness. Fresh org:sso-credentials admission still applies to every call.
func (s *ProviderCredentialsService) WithEnabledCredentialCutover() (*ProviderCredentialsService, error) {
	if s == nil || s.base == nil || s.browserKey || s.metadataApproval != nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.enabledCutover = true
	return &selected, nil
}

// admitsOverlapPolicy keeps the original disabled selection for every service
// and accepts the enabled selection only on an explicitly aware copy, for an
// installed credential: an OIDC or OAuth 2.0 client secret or a SAML SP
// signing key. SAML IdP trust stays with pin rotation and metadata refresh.
func (s *ProviderCredentialsService) admitsOverlapPolicy(policy sso.CredentialOverlapPolicy, binding sso.CredentialReferenceContext) bool {
	if policy.Validate() == nil {
		return true
	}
	if !s.enabledCutover || policy.ValidateForEnabledProvider() != nil {
		return false
	}
	switch binding.Protocol {
	case providerProtocolOIDC, providerProtocolOAuth2:
		return binding.Purpose == "client-secret"
	case providerProtocolSAML:
		return binding.Purpose == sso.SAMLSigningCredentialPurpose
	}
	return false
}

func (p *ProviderCredentialsContributor) cutsOverEnabledCredential() bool {
	return p != nil && p.service != nil && p.service.enabledCutover && !p.refreshesSAMLMetadata() &&
		p.request.OverlapPolicy.ValidateForEnabledProvider() == nil
}

// requiresEnabledProvider selects the profiles that act on an enabled
// installation and therefore carry its re-sealed enablement proof.
func (p *ProviderCredentialsContributor) requiresEnabledProvider() bool {
	return p.refreshesSAMLMetadata() || p.cutsOverEnabledCredential()
}

// WithEnabledCredentialCutover returns a copy of the original-browser
// credential service that also accepts sso.NewEnabledNoCredentialOverlapPolicy
// for an already-enabled static OIDC provider. Cookie/CSRF custody, fresh
// org:sso-credentials authority, the prepared-key owner and exact original
// recovery are unchanged; the original service keeps rejecting that policy.
// The cutover semantics are those of ProviderCredentialsService's selection.
func (s *ProviderCredentialsBrowserService) WithEnabledCredentialCutover() (*ProviderCredentialsBrowserService, error) {
	if s == nil {
		return nil, sso.ErrInvalidInput
	}
	selected, err := selectBrowserCutover(s.credentials)
	if err != nil {
		return nil, err
	}
	return &ProviderCredentialsBrowserService{credentials: selected}, nil
}

// WithEnabledCredentialCutover returns a copy of the original-browser OAuth 2.0
// credential service that also accepts the enabled immediate cutover of an
// already-enabled provider's client secret. Browser custody, authority and
// exact key recovery are unchanged; the original copy keeps refusing it.
// OAuth 2.0 grants stored before a cutover can then no longer be refreshed or
// revoked, and their upstream tokens stay valid at the IdP until they expire:
// revoke them before cutting over.
func (s *ProviderCredentialsOAuth2BrowserService) WithEnabledCredentialCutover() (*ProviderCredentialsOAuth2BrowserService, error) {
	if s == nil {
		return nil, sso.ErrInvalidInput
	}
	selected, err := selectBrowserCutover(s.credentials)
	if err != nil {
		return nil, err
	}
	return &ProviderCredentialsOAuth2BrowserService{credentials: selected}, nil
}

// WithEnabledCredentialCutover returns a copy of the original-browser SAML SP
// signing credential service that also accepts the enabled immediate cutover
// of an already-enabled provider's SP signing key. IdP trust is never cut over;
// browser custody, authority and exact key recovery are unchanged.
func (s *ProviderCredentialsSAMLBrowserService) WithEnabledCredentialCutover() (*ProviderCredentialsSAMLBrowserService, error) {
	if s == nil {
		return nil, sso.ErrInvalidInput
	}
	selected, err := selectBrowserCutover(s.credentials)
	if err != nil {
		return nil, err
	}
	return &ProviderCredentialsSAMLBrowserService{credentials: selected}, nil
}

func selectBrowserCutover(c *ProviderCredentialsService) (*ProviderCredentialsService, error) {
	if c == nil || c.base == nil || !c.browserKey || c.metadataApproval != nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *c
	selected.enabledCutover = true
	return &selected, nil
}
