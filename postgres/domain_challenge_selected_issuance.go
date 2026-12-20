package postgres

import (
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

// Metadata identifies the sole selected original. Kernel must authenticate its
// receipt and retained output before observation; this read grants no authority.
func (s *domainChallengeGenerationStore) readSelectedIssuance(ctx context.Context, tenant identity.TenantID, organizationID, claimID string) (kernel.SSODomainChallengeIssuanceSelection, error) {
	var selected kernel.SSODomainChallengeIssuanceSelection
	if s == nil || s.pool == nil || ctx == nil || !providerID(string(tenant)) || !providerID(organizationID) || !providerID(claimID) {
		return selected, sso.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	var ownership, claim, generation, preparation, actor, command string
	var fingerprint, digest []byte
	err := s.pool.Raw().QueryRow(bounded, `SELECT h.ownership_version::text,h.claim_version::text,h.canonical_domain,
 h.generation::text,h.method,h.actor_id,h.command_id,h.fingerprint,h.preparation_generation::text,
 h.challenge_digest,h.issued_at,h.expires_at
 FROM sso.domain_challenge_generation_slots s JOIN sso.domain_challenge_generation_history h
 USING(tenant_id,organization_id,claim_id,generation,ownership_version,claim_version,canonical_domain)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.claim_id=$3`, string(tenant), organizationID, claimID).Scan(&ownership, &claim, &selected.Intent.Domain, &generation, &selected.Intent.Method, &actor, &command, &fingerprint, &preparation, &digest, &selected.IssuedAt, &selected.ExpiresAt)
	if err != nil {
		return selected, storeError(bounded, err)
	}
	selected.TenantID = tenant
	selected.Intent.OrganizationID, selected.Intent.ClaimID = organizationID, claimID
	for _, version := range []struct {
		text   string
		target *uint64
	}{{ownership, &selected.Intent.OwnershipVersion}, {claim, &selected.Intent.ClaimVersion}, {generation, &selected.Intent.Generation}, {preparation, &selected.PreparationGeneration}} {
		value, err := strconv.ParseUint(version.text, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != version.text {
			return kernel.SSODomainChallengeIssuanceSelection{}, sso.ErrUnavailable
		}
		*version.target = value
	}
	selected.CommandID, err = identity.ParseCommandID(command)
	if err != nil || !providerID(actor) || len(fingerprint) != 32 || len(digest) != 32 {
		return kernel.SSODomainChallengeIssuanceSelection{}, sso.ErrUnavailable
	}
	selected.IssuerID = identity.UserID(actor)
	copy(selected.Fingerprint[:], fingerprint)
	copy(selected.Digest[:], digest)
	selected.IssuedAt = selected.IssuedAt.UTC().Truncate(time.Microsecond)
	selected.ExpiresAt = selected.ExpiresAt.UTC().Truncate(time.Microsecond)
	if _, err := kernel.SSODomainChallengeFields(selected.Intent); err != nil || selected.Fingerprint == ([32]byte{}) || selected.Digest == ([32]byte{}) || selected.IssuedAt.IsZero() || !selected.ExpiresAt.After(selected.IssuedAt) || selected.ExpiresAt.Sub(selected.IssuedAt) > 24*time.Hour {
		return kernel.SSODomainChallengeIssuanceSelection{}, sso.ErrUnavailable
	}
	return selected, nil
}
