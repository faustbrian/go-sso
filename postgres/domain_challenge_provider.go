package postgres

import (
	"context"
	"crypto/sha256"
	"strconv"

	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// Current pending OIDC configuration is authenticated outside Work; only its
// bounded immutable commitment is retained for the same-Work SHARE fence. This
// neither enables a provider nor reads credentials or contacts an issuer.
type domainProviderSnapshot struct {
	provider         string
	version, mapping uint64
	configuration    [32]byte
}

const domainProviderSnapshotSQL = `SELECT metadata_version::text,
 COALESCE(metadata_mapping_version,mapping_version)::text,
 COALESCE(metadata_configuration_envelope,configuration_envelope),pending_domains,enabled
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`

type domainProviderRow struct {
	version, mapping string
	configuration    []byte
	pending          int32
	enabled          bool
}

func (r *domainProviderRow) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&r.version, &r.mapping, &r.configuration, &r.pending, &r.enabled)
}

func (s *ProviderService) observeDomainProvider(ctx context.Context, provider string, version uint64, domain string) (*domainProviderSnapshot, error) {
	if s == nil || ctx == nil || !providerID(provider) || version == 0 {
		return nil, sso.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	var row domainProviderRow
	if err := row.scan(s.pool.Raw().QueryRow(bounded, domainProviderSnapshotSQL, string(s.authentication.TenantID), s.updateOrganization, provider)); err != nil {
		return nil, providerError(bounded, err)
	}
	if row.version != strconv.FormatUint(version, 10) || row.enabled {
		return nil, sso.ErrConflict
	}
	if row.pending != 1 || len(row.configuration) == 0 || len(row.configuration) > 65536 {
		return nil, sso.ErrForbidden
	}
	mapping, err := strconv.ParseUint(row.mapping, 10, 64)
	if err != nil || mapping == 0 {
		return nil, sso.ErrUnavailable
	}
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": string(s.authentication.TenantID), "organization": s.updateOrganization, "provider": provider, "protocol": providerProtocolOIDC, "purpose": "static-configuration", "version": row.version})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	codec := ProviderContributor{service: s}
	plain, err := codec.openUpdateConfiguration(bounded, aad, row.configuration)
	defer clear(plain)
	if err != nil {
		return nil, err
	}
	domains, err := readProviderConfigurationDomains(providerProtocolOIDC, plain, mapping, 1)
	if err != nil || len(domains) != 1 || domains[0] != domain {
		return nil, sso.ErrForbidden
	}
	return &domainProviderSnapshot{provider: provider, version: version, mapping: mapping, configuration: sha256.Sum256(row.configuration)}, nil
}

func (p *domainProviderSnapshot) require(ctx context.Context, w kernel.Work, service *ProviderService, intent kernel.SSODomainChallengeIntent) error {
	if p == nil || service == nil || p.provider != intent.ProviderID || p.version != intent.ProviderVersion || p.version == 0 || p.configuration == ([32]byte{}) {
		return sso.ErrForbidden
	}
	rows, err := w.Query(ctx, domainProviderSnapshotSQL+` FOR SHARE`, string(service.authentication.TenantID), intent.OrganizationID, p.provider)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return sso.ErrConflict
	}
	var row domainProviderRow
	if err := row.scan(rows); err != nil {
		return err
	}
	if rows.Next() {
		return sso.ErrUnavailable
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if row.enabled || row.pending != 1 || row.version != strconv.FormatUint(p.version, 10) || row.mapping != strconv.FormatUint(p.mapping, 10) || len(row.configuration) == 0 || len(row.configuration) > 65536 || sha256.Sum256(row.configuration) != p.configuration {
		return sso.ErrConflict
	}
	return nil
}
