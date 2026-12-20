package postgres

import (
	"context"
	"crypto/sha256"
	"strconv"
	"time"

	"github.com/faustbrian/go-sso"
)

type providerSAMLCallbackMaterial struct {
	profile    providerSAMLLoginProfile
	enabled    bool
	validUntil time.Time
}

// This selects only the acknowledged original SP transaction, not a current
// route. Native disable reseals the unchanged SAML metadata at the immediate
// successor; the signer and mapping must still belong to the original start.
const providerSAMLLoginCallbackMaterialSQL = `WITH exact_login AS MATERIALIZED (
 SELECT organization_id,provider_id,provider_version,credential_generation,mapping_version,
 start_command_id,callback_command_id,protocol,pkce_key_version,pkce_commitment,verifier_envelope,issued_at,expires_at,completed_at
 FROM sso_providers.login_transactions
 WHERE tenant_id=$1 AND state_key_version=$9 AND state_digest=$10
 ), installed
 (version,mapping,configuration,pending,enabled,generation,credential_version,credential,credential_context) AS (` + providerEnablePredecessorSQL + `
 AND p.protocol='saml' AND p.pending_domains=1 AND c.generation=$5::numeric
 AND COALESCE(p.metadata_mapping_version,p.mapping_version)=$6::numeric
 AND c.provider_version BETWEEN 2 AND $4::numeric AND p.issuer_digest=$14
 AND ((p.enabled AND p.metadata_version=$4::numeric AND p.enablement_credential_generation=$5::numeric)
  OR (NOT p.enabled AND p.metadata_version=$4::numeric+1))
 AND octet_length(COALESCE(p.metadata_configuration_envelope,p.configuration_envelope)) BETWEEN 1 AND 65536
 AND octet_length(c.envelope) BETWEEN 1 AND 32768 AND octet_length(c.credential_context) BETWEEN 1 AND 4096
 )
 SELECT i.* FROM installed i CROSS JOIN exact_login l
 WHERE l.organization_id=$2 AND l.provider_id=$3
 AND l.provider_version=$4::numeric AND l.credential_generation=$5::numeric AND l.mapping_version=$6::numeric
 AND l.start_command_id=$7 AND l.callback_command_id=$8 AND l.protocol='saml'
 AND l.pkce_key_version IS NULL AND l.pkce_commitment IS NULL AND l.verifier_envelope IS NULL
 AND l.issued_at=$11::timestamptz AND l.expires_at=$12::timestamptz AND l.completed_at IS NULL
 AND clock_timestamp()>=$11::timestamptz AND clock_timestamp()<LEAST($12::timestamptz,$13::timestamptz)`

func providerSAMLLoginCallbackMaterialArgs(found providerLoginCallbackLookup, original providerLoginStartInput, authority providerLoginCallbackAuthority) []any {
	row, metadata := found.Row, found.Binding.Metadata
	issuer := sha256.Sum256([]byte(original.Issuer))
	return []any{string(row.TenantID), row.OrganizationID, row.ProviderID,
		strconv.FormatUint(row.ProviderVersion, 10), strconv.FormatUint(row.CredentialGeneration, 10), strconv.FormatUint(row.MappingVersion, 10),
		string(row.StartCommandID), string(metadata.CallbackCommand), int64(metadata.StateKey), metadata.StateDigest[:],
		row.IssuedAt, row.ExpiresAt, authority.deadline, issuer[:]}
}

func (s *ProviderLoginService) readProviderSAMLCallbackMaterial(ctx context.Context, found providerLoginCallbackLookup, original providerLoginStartInput, authority providerLoginCallbackAuthority, configured StaticSAMLLoginProfile) (providerSAMLCallbackMaterial, error) {
	if s == nil || ctx == nil || s.router == nil || s.router.pool == nil || s.router.pool.Raw() == nil || s.router.config.Clock == nil ||
		s.router.config.Envelope == nil || !s.router.protocolRegistry || s.router.samlRouteValidate == nil {
		return providerSAMLCallbackMaterial{}, sso.ErrForbidden
	}
	if err := ctx.Err(); err != nil {
		return providerSAMLCallbackMaterial{}, err
	}
	now := s.router.config.Clock.Now().UTC()
	if original.Protocol != providerProtocolSAML || found.Row.Protocol != providerProtocolSAML || original.Link != nil ||
		found.Row.TenantID != s.config.TenantID || original.RoutePolicy != s.router.config.PolicyVersion ||
		!validProviderLoginCallbackMaterialInput(found, original, authority, now) {
		return providerSAMLCallbackMaterial{}, sso.ErrForbidden
	}
	configured, err := normalizeStaticSAMLLoginProfile(configured)
	if err != nil || configured.ProviderID != original.ProviderID || configured.OrganizationID != original.Proof.OrganizationID ||
		configured.Domain != original.Proof.Domain || configured.TrustedOrigin != s.config.Origin ||
		configured.ProviderVersion != original.ProviderVersion || configured.CredentialGeneration != original.Generation ||
		configured.MappingVersion != original.MappingVersion || configured.RequiredAuthenticationContext != original.SAMLRequiredAuthenticationContext {
		return providerSAMLCallbackMaterial{}, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, min(s.config.Coordinator.MaximumDuration, authority.deadline.Sub(now)))
	defer cancel()

	var stored providerEnableStored
	defer func() {
		clear(stored.configuration)
		clear(stored.credential)
		clear(stored.credentialContext)
	}()
	args := providerSAMLLoginCallbackMaterialArgs(found, original, authority)
	if err := stored.scan(s.router.pool.Raw().QueryRow(ctx, providerSAMLLoginCallbackMaterialSQL, args...)); err != nil {
		return providerSAMLCallbackMaterial{}, providerError(ctx, err)
	}
	version, err := strconv.ParseUint(stored.version, 10, 64)
	if err != nil || stored.pending != 1 || stored.mapping != strconv.FormatUint(original.MappingVersion, 10) ||
		stored.generation != strconv.FormatUint(original.Generation, 10) {
		return providerSAMLCallbackMaterial{}, sso.ErrUnavailable
	}
	if stored.enabled {
		if version != original.ProviderVersion {
			return providerSAMLCallbackMaterial{}, sso.ErrForbidden
		}
	} else {
		if version <= original.ProviderVersion || version-original.ProviderVersion != 1 {
			return providerSAMLCallbackMaterial{}, sso.ErrForbidden
		}
		var command string
		var binding []byte
		err := s.router.pool.Raw().QueryRow(ctx, providerLoginCallbackDrainSQL,
			args[0], args[1], args[2], args[3], authority.deadline).Scan(&command, &binding)
		defer clear(binding)
		if err != nil {
			return providerSAMLCallbackMaterial{}, providerError(ctx, err)
		}
		if !validProviderLoginCallbackDisableBinding(found.Row, command, binding) {
			return providerSAMLCallbackMaterial{}, sso.ErrForbidden
		}
	}
	installed, err := strconv.ParseUint(stored.credentialVersion, 10, 64)
	if err != nil || installed < 2 || installed > original.ProviderVersion {
		return providerSAMLCallbackMaterial{}, sso.ErrUnavailable
	}
	var signerExpiry time.Time
	err = withAuthenticatedProtocolProviderCredential(ctx, s.router.config.Envelope, providerProtocolSAML,
		string(found.Row.TenantID), found.Row.OrganizationID, found.Row.ProviderID, stored.credential, stored.credentialContext,
		original.Generation, installed, func(ctx context.Context, plain []byte) error {
			var err error
			signerExpiry, err = checkedSAMLSigningExpiry(ctx, s.router.samlRouteValidate, plain, found.ObservedAt)
			return err
		})
	if err != nil {
		return providerSAMLCallbackMaterial{}, err
	}
	issuer := sha256.Sum256([]byte(original.Issuer))
	profile, err := s.router.openProviderSAMLLoginProfile(ctx, string(original.Proof.TenantID), configured, stored.version, issuer[:], stored.configuration)
	if err != nil {
		return providerSAMLCallbackMaterial{}, err
	}
	if profile.configuration.EntityID != original.Issuer || profile.configuration.RedirectEndpoint != original.AuthorizationEndpoint ||
		profile.acsURL != original.ProtocolRedirectURI {
		return providerSAMLCallbackMaterial{}, sso.ErrForbidden
	}
	deadline := earlierLoginTime(authority.deadline, signerExpiry)
	if err := ctx.Err(); err != nil {
		return providerSAMLCallbackMaterial{}, err
	}
	now = s.router.config.Clock.Now().UTC()
	if !now.Before(deadline) || !validProviderLoginCallbackMaterialInput(found, original, authority, now) {
		return providerSAMLCallbackMaterial{}, sso.ErrForbidden
	}
	return providerSAMLCallbackMaterial{profile: profile, enabled: stored.enabled, validUntil: deadline}, nil
}
