package postgres

import (
	"context"
	"encoding/base64"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const providerDeletionSessionSourceProfile = "provider-deletion-session-sources-v1"

const (
	deletionSessionSourceSP int16 = 1 << iota
	deletionSessionSourceIDP
)

func requiredProviderDeletionSessionSources(protocol string) int16 {
	switch protocol {
	case providerProtocolOIDC, providerProtocolOAuth2:
		return deletionSessionSourceSP
	case providerProtocolSAML:
		// A currently missing or disabled IdP profile cannot disprove an
		// issuance retained from an earlier trusted deployment.
		return deletionSessionSourceSP | deletionSessionSourceIDP
	default:
		return 0
	}
}

// ProviderDeletionSessionSourceManifest identifies the immutable source
// applicability of one native identity/session deletion consumer. Exhaustion
// of a required stream is recorded separately; this value acknowledges none.
type ProviderDeletionSessionSourceManifest struct {
	CascadeID  organization.CascadeID
	Generation uint64
	Version    uint16
	SP         bool
	IDP        bool
}

// Requires reports whether the exact frozen generation requires the selected
// source stream. The zero value establishes no applicability.
func (m ProviderDeletionSessionSourceManifest) Requires(source ProviderDeletionSessionSource) bool {
	return m.Version == 1 && (source == ProviderDeletionSessionSP && m.SP || source == ProviderDeletionSessionIDP && m.IDP)
}

// WithProviderDeletionSessionSourceManifest opts newly admitted deletions into
// the frozen source profile. Apply its forward migration before selection and
// preserve the same profile on command replay. A legacy tombstone does not
// adopt current settings, and the operation does not settle any source.
func (s *ProviderService) WithProviderDeletionSessionSourceManifest() (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletion == nil {
		return nil, sso.ErrInvalidInput
	}
	bound := *s
	bound.deletionSessionSources = true
	return &bound, nil
}

const insertProviderDeletionSessionSourceManifestSQL = `INSERT INTO sso_providers.provider_deletion_session_source_manifests
 (cascade_id,generation,profile_version,protocol,required_streams) VALUES($1,1,1,$2,$3)`

const readProviderDeletionSessionSourceManifestSQL = `SELECT p.protocol,m.profile_version,m.protocol,m.required_streams
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 LEFT JOIN sso_providers.provider_deletion_session_source_manifests m
  ON (m.cascade_id,m.generation,m.consumer_id)=(u.cascade_id,u.generation,u.consumer_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1
 AND u.consumer_id='identity/session' AND u.state IN ('pending','applied') AND u.contract_version=$7 AND u.contract_fingerprint=$8`

// ObserveProviderDeletionSessionSourceManifest returns the frozen applicability
// for the exact pending generation under current ordinary deletion authority.
// Missing legacy proof is unavailable; live routes and installed tables are
// not alternatives to the original selection. There is no mutation or ack.
func (s *ProviderService) ObserveProviderDeletionSessionSourceManifest(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64,
) (ProviderDeletionSessionSourceManifest, error) {
	var zero ProviderDeletionSessionSourceManifest
	if ctx == nil || s == nil || s.pool == nil || !providerID(s.updateOrganization) || !providerID(string(provider)) || generation == 0 {
		return zero, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return zero, sso.ErrInvalidInput
	}
	if !s.deletionSessionSources {
		return zero, sso.ErrForbidden
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	contract := s.deletion.ConsumerContracts["identity/session"]
	var protocol string
	var manifestProtocol *string
	var version, streams *int16
	err := s.pool.Raw().QueryRow(ctx, readProviderDeletionSessionSourceManifestSQL, string(s.authentication.TenantID),
		s.updateOrganization, string(provider), raw, strconv.FormatUint(generation, 10), providerDeletionRequested,
		int64(contract.Version), contract.Fingerprint[:]).Scan(&protocol, &version, &manifestProtocol, &streams)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	required := requiredProviderDeletionSessionSources(protocol)
	if version == nil || *version != 1 || manifestProtocol == nil || *manifestProtocol != protocol || streams == nil || required == 0 || *streams != required {
		return zero, sso.ErrUnavailable
	}
	return ProviderDeletionSessionSourceManifest{CascadeID: cascade, Generation: generation, Version: 1,
		SP: required&deletionSessionSourceSP != 0, IDP: required&deletionSessionSourceIDP != 0}, nil
}
