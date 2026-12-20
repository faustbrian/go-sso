package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// This metadata-only projection is custody, not an authenticated proof receipt.
// In particular it cannot be passed to the legacy generation-free observer.
// The owning Kernel must authenticate the committed original issuance before a
// separate selected Organization proof profile may consume any generation.
type domainChallengeGenerationCustody struct {
	TenantID  identity.TenantID
	Intent    kernel.SSODomainChallengeIntent
	ActorID   identity.UserID
	CommandID identity.CommandID
	Digest    [32]byte
}

func (domainChallengeGenerationCustody) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.domainChallengeGenerationCustody(redacted)"))
}

func (s *domainChallengeGenerationStore) readSelectedCustody(ctx context.Context, tenant identity.TenantID,
	organizationID, claimID string,
) (domainChallengeGenerationCustody, error) {
	var out domainChallengeGenerationCustody
	if s == nil || s.pool == nil || s.claims == nil || ctx == nil || !providerID(string(tenant)) || !providerID(organizationID) || !providerID(claimID) {
		return out, sso.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	var ownership, claim, generation, command, actor string
	var digest []byte
	err := s.pool.Raw().QueryRow(bounded, `SELECT h.ownership_version::text,h.claim_version::text,h.canonical_domain,
 h.generation::text,h.method,h.actor_id,h.command_id,h.challenge_digest
 FROM sso.domain_challenge_generation_slots s JOIN sso.domain_challenge_generation_history h
 USING(tenant_id,organization_id,claim_id,generation,ownership_version,claim_version,canonical_domain)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.claim_id=$3`,
		string(tenant), organizationID, claimID).Scan(&ownership, &claim, &out.Intent.Domain, &generation, &out.Intent.Method,
		&actor, &command, &digest)
	if err != nil {
		return out, storeError(bounded, err)
	}
	out.TenantID = tenant
	out.Intent.OrganizationID, out.Intent.ClaimID = organizationID, claimID
	for _, v := range []struct {
		text   string
		target *uint64
	}{
		{ownership, &out.Intent.OwnershipVersion}, {claim, &out.Intent.ClaimVersion}, {generation, &out.Intent.Generation},
	} {
		value, err := strconv.ParseUint(v.text, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != v.text {
			return domainChallengeGenerationCustody{}, sso.ErrUnavailable
		}
		*v.target = value
	}
	out.CommandID, err = identity.ParseCommandID(command)
	if err != nil || !providerID(actor) || len(digest) != 32 {
		return domainChallengeGenerationCustody{}, sso.ErrUnavailable
	}
	if _, err := kernel.SSODomainChallengeFields(out.Intent); err != nil {
		return domainChallengeGenerationCustody{}, sso.ErrUnavailable
	}
	out.ActorID = identity.UserID(actor)
	copy(out.Digest[:], digest)
	return out, nil
}

// checkSelected is only the issuance contributor's final-commit fence. It is
// not the missing Organization ApplyDomainProof consumer: the closed issuance
// guard deliberately refuses another operation or a caller-provided observer.
func (s *domainChallengeGenerationStore) checkSelected(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, claim organization.DomainClaim, wire []byte,
) error {
	if s == nil || s.pool == nil || s.claims == nil || ctx == nil || owner == nil || len(wire) == 0 || len(wire) > 96<<10 {
		return sso.ErrInvalidInput
	}
	intent, ok := kernel.SSODomainChallengeCommandIntent(command)
	if !ok {
		return sso.ErrForbidden
	}
	if err := w.RequireSSODomainChallenge(ctx, owner, command, intent); err != nil {
		return err
	}
	if err := s.claims.RequireSSODomainChallengeClaim(ctx, w, owner, command, intent, claim); err != nil {
		return err
	}
	binding, fp, generation, err := w.SSODomainChallengeExecutionIdentity(ctx, owner, command, intent)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(wire)
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM sso.domain_challenge_generation_slots s
 JOIN sso.domain_challenge_generation_history h
 USING(tenant_id,organization_id,claim_id,generation,ownership_version,claim_version,canonical_domain)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.claim_id=$3 AND s.generation=$4::numeric
 AND s.ownership_version=$5::numeric AND s.claim_version=$6::numeric AND s.canonical_domain=$7
 AND h.command_id=$8 AND h.fingerprint=$9 AND h.execution_generation=$10::numeric AND h.preparation_digest=$11
 AND clock_timestamp()>=h.issued_at AND clock_timestamp()<h.expires_at)`,
		string(binding.TenantID), intent.OrganizationID, intent.ClaimID, strconv.FormatUint(intent.Generation, 10),
		strconv.FormatUint(intent.OwnershipVersion, 10), strconv.FormatUint(intent.ClaimVersion, 10), intent.Domain,
		string(binding.CommandID), fp[:], strconv.FormatUint(generation, 10), hash[:])
	var selected bool
	if err := oneDomainChallengeGenerationRow(rows, err, &selected); err != nil {
		return err
	}
	if !selected {
		return sso.ErrConflict
	}
	return nil
}
