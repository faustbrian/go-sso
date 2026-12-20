package postgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

// This explicit provider-bound projection alone references the additive provider
// columns. Old domain-only readers keep working without installing that schema.
// The second primary-key read must retain the identical original command and
// fingerprint; any concurrent selected-slot successor fails closed. Neither
// read is authority until Kernel authenticates its original retained output.
func (s *domainChallengeGenerationStore) readSelectedProviderIssuance(ctx context.Context, tenant identity.TenantID, organizationID, claimID string) (kernel.SSODomainChallengeIssuanceSelection, error) {
	selected, err := s.readSelectedIssuance(ctx, tenant, organizationID, claimID)
	if err != nil {
		return selected, err
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	var provider, version string
	err = s.pool.Raw().QueryRow(bounded, `SELECT h.provider_id,h.provider_version::text
 FROM sso.domain_challenge_generation_slots s JOIN sso.domain_challenge_generation_history h
 USING(tenant_id,organization_id,claim_id,generation,ownership_version,claim_version,canonical_domain)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.claim_id=$3 AND h.command_id=$4 AND h.fingerprint=$5`, string(tenant), organizationID, claimID, string(selected.CommandID), selected.Fingerprint[:]).Scan(&provider, &version)
	if err != nil {
		return kernel.SSODomainChallengeIssuanceSelection{}, storeError(bounded, err)
	}
	parsed, err := strconv.ParseUint(version, 10, 64)
	if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != version || !providerID(provider) {
		return kernel.SSODomainChallengeIssuanceSelection{}, sso.ErrForbidden
	}
	selected.Intent.ProviderID, selected.Intent.ProviderVersion = provider, parsed
	return selected, nil
}
