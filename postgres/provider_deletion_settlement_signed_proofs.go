package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

type providerDeletionSettlementSignedProof struct {
	storedProviderDeletionSCIMConsumer
	consumer           string
	contract           int64
	fingerprint        []byte
	batch, retirement  []byte
	projection, source []byte
	epoch              *string
}

func (p *providerDeletionSessionAckPhase) captureProviderDeletionSettlementProjections() error {
	// Application-owned adapters provide immutable projection identities, not
	// authority or health observations. Resolve them before borrowing Work.
	cache := p.service.deletionSessionCache
	configured, err := cache.invalidator.LifecycleProjectionDigest()
	if err != nil || configured != cache.digest {
		return identity.UnavailableError{}
	}
	projection, err := p.service.config.Organizations.ProviderRoleProjectionDigest(p.service.authentication.TenantID, organization.ID(p.scope.OrganizationID))
	if err != nil {
		return identity.UnavailableError{}
	}
	p.settlementAuthProjection = projection
	return nil
}

// Keep the proof owner rows locked until the terminal cascade update commits.
// No caller-supplied wire, detached observation, or cache transport participates.
const lockProviderDeletionSettlementSignedProofsSQL = `SELECT u.consumer_id,c.aggregate_version::text,
 c.trigger_event_id,u.state,u.applied_command_id,u.applied_at,
 CASE u.consumer_id WHEN 'sso' THEN u.sso_ack_key_version
 WHEN 'identity/session/valkey' THEN u.cache_ack_key_version
 WHEN 'organization' THEN u.organization_ack_key_version
 WHEN 'authorization' THEN u.authorization_ack_key_version
 WHEN 'authorization/valkey' THEN u.authorization_cache_ack_key_version ELSE u.scim_ack_key_version END,
 CASE u.consumer_id WHEN 'sso' THEN u.sso_acknowledgement
 WHEN 'identity/session/valkey' THEN u.cache_acknowledgement
 WHEN 'organization' THEN u.organization_acknowledgement
 WHEN 'authorization' THEN u.authorization_acknowledgement
 WHEN 'authorization/valkey' THEN u.authorization_cache_acknowledgement ELSE u.scim_acknowledgement END,
 u.contract_version,u.contract_fingerprint,
 CASE u.consumer_id WHEN 'organization' THEN u.organization_ack_batch_command_id
 WHEN 'authorization' THEN u.authorization_ack_batch_command_id END,
 u.sso_ack_retirement_command_id,u.authorization_cache_projection_digest,
 u.authorization_cache_source_command_id,u.authorization_cache_epoch::text` + providerDeletionOriginalSourceSQL + `
 AND c.command_id=$7 AND c.trigger_event_id=$8 AND c.aggregate_version=$9::numeric
 AND u.consumer_id IN ('sso','identity/session/valkey','organization','authorization','authorization/valkey','scim','scim/organization')
 ORDER BY u.consumer_id FOR SHARE OF p,c,e,u`

func (p *providerDeletionSessionAckPhase) verifySettlementSignedProofs(ctx context.Context, w kernel.Work,
	original providerDeletionSettlementOrigin, applied map[string]identity.CommandID,
) error {
	if p.scope.Generation != 1 || original.major != 1 || original.minor != 0 {
		return identity.UnavailableError{}
	}
	args := []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested}
	proofs, err := readSettlementSignedProofs(w.Query(ctx, lockProviderDeletionSettlementSignedProofsSQL,
		append(append([]any{}, args...), string(original.command), original.event, strconv.FormatUint(original.version, 10))...))
	defer func() {
		for _, proof := range proofs {
			clear(proof.wire)
		}
	}()
	if err != nil {
		return err
	}
	if len(proofs) != 7 {
		return identity.UnavailableError{}
	}
	if err := requireProviderDeletionConsumerGuard(ctx, w, providerDeletionAuthorizationCacheGuardSQL); err != nil {
		return err
	}
	orgBatch := proofs["organization"].batch
	if len(orgBatch) != 16 || !bytes.Equal(orgBatch, proofs["authorization"].batch) {
		return identity.UnavailableError{}
	}
	if _, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(orgBatch)); err != nil {
		return identity.UnavailableError{}
	}
	cacheRevision, err := p.settlementSessionCacheTerminal(ctx, w, args[:5])
	if err != nil {
		return err
	}
	if err := p.settlementOIDCRetirement(ctx, w, args[:5], proofs["sso"].retirement); err != nil {
		return err
	}
	cacheEpoch, err := p.settlementAuthorizationCacheLineage(proofs["authorization/valkey"], applied["authorization"])
	if err != nil {
		return err
	}
	// SSO internal retirement and directory exhaustion have fixed 0-to-1
	// owner transitions; their signed versions are not the provider version.
	revisions := map[string]uint64{"sso": 1, "identity/session/valkey": cacheRevision,
		"authorization/valkey": cacheEpoch, "scim/organization": 1}
	var organizationRevision, authorizationRevision uint64
	for owner, proof := range proofs {
		selected, found := p.service.deletion.ConsumerContracts[owner]
		if !found || proof.at == nil || proof.sourceVersion != original.version || proof.event != original.event ||
			proof.contract != int64(selected.Version) || !bytes.Equal(proof.fingerprint, selected.Fingerprint[:]) {
			return identity.UnavailableError{}
		}
		ack, err := readSignedProviderDeletionConsumerProof(proof.storedProviderDeletionSCIMConsumer, applied[owner], p.settlementProofKeys(owner))
		if err != nil {
			return err
		}
		signed := providerDeletionAcknowledgementSpec(ack)
		revision := revisions[owner]
		switch owner {
		case "organization", "authorization", "scim":
			// These producers authenticate their native final checkpoints
			// before signing. Exhaustion cannot subsequently advance, and
			// the applied SSO rows and proof bytes are immutable.
			revision = signed.CheckpointVersion
		}
		if revision == 0 {
			return identity.UnavailableError{}
		}
		spec := identity.LifecycleAcknowledgementSpecV1{CascadeID: p.scope.CascadeID, Generation: p.scope.Generation,
			ConsumerID: owner, ContractVersion: selected.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
			EventID: original.event, EventSchemaMajor: original.major, EventSchemaMinor: original.minor,
			CheckpointVersion: revision, MutationVersion: revision, Status: identity.LifecycleAcknowledgementApplied,
			OccurredAtMicroseconds: proof.at.UnixMicro()}
		if signed != spec {
			return identity.UnavailableError{}
		}
		switch owner {
		case "organization":
			organizationRevision = revision
		case "authorization":
			authorizationRevision = revision
		}
	}
	if organizationRevision == 0 || organizationRevision != authorizationRevision {
		return identity.UnavailableError{}
	}
	return nil
}

func readSettlementSignedProofs(rows *kernel.WorkRows, err error) (map[string]providerDeletionSettlementSignedProof, error) {
	proofs := make(map[string]providerDeletionSettlementSignedProof)
	if err != nil {
		return proofs, err
	}
	defer rows.Close()
	for rows.Next() {
		var proof providerDeletionSettlementSignedProof
		var version string
		err := rows.Scan(&proof.consumer, &version, &proof.event, &proof.state, &proof.command, &proof.at,
			&proof.keyVersion, &proof.wire, &proof.contract, &proof.fingerprint, &proof.batch,
			&proof.retirement, &proof.projection, &proof.source, &proof.epoch)
		if err != nil {
			clear(proof.wire)
			return proofs, err
		}
		proof.sourceVersion, err = strconv.ParseUint(version, 10, 64)
		_, duplicate := proofs[proof.consumer]
		if err != nil || strconv.FormatUint(proof.sourceVersion, 10) != version || duplicate || len(proofs) >= 7 {
			clear(proof.wire)
			return proofs, identity.UnavailableError{}
		}
		proofs[proof.consumer] = proof
	}
	return proofs, rows.Err()
}

func (p *providerDeletionSessionAckPhase) settlementProofKeys(owner string) map[uint32]identity.LifecycleAcknowledgementEvidenceKey {
	s := p.service
	switch owner {
	case "sso":
		if s.deletionSSOOIDCAck != nil {
			return s.deletionSSOOIDCAck.Keys
		}
	case "identity/session/valkey":
		if s.deletionSessionAck != nil {
			return s.deletionSessionAck.Keys
		}
	case "organization":
		if s.deletionOrganizationAck != nil {
			return s.deletionOrganizationAck.Keys
		}
	case "authorization":
		if s.deletionAuthorizationAck != nil {
			return s.deletionAuthorizationAck.Keys
		}
	case "authorization/valkey":
		if s.deletionAuthorizationCache != nil {
			return s.deletionAuthorizationCache.Keys
		}
	case "scim":
		if s.deletionSCIMAck != nil {
			return s.deletionSCIMAck.Keys
		}
	case "scim/organization":
		if s.deletionSCIMOrganizationAck != nil {
			return s.deletionSCIMOrganizationAck.Keys
		}
	}
	return nil
}

const lockProviderDeletionSettlementSessionCacheSQL = `SELECT q.revision,q.projection_digest,q.session_ack_digest,u.session_ack_digest,
 q.last_command_id,j.command_id
 FROM sso_providers.provider_deletion_session_cache_progress q
 JOIN sso_providers.providers p ON p.deletion_cascade_id=q.cascade_id
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(q.cascade_id,q.generation) AND u.consumer_id='identity/session'
 JOIN identity.commands j ON j.command_id=q.last_command_id AND j.tenant_id=$1
 AND j.purpose='identity.sso.provider-deletion.session-cache-checkpoint' AND j.state='committed'
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3
 AND q.cascade_id=$4 AND q.generation=$5::numeric AND q.consumer_id='identity/session/valkey' AND q.exhausted
 AND u.state='applied' FOR SHARE OF p,q,u,j`

func (p *providerDeletionSessionAckPhase) settlementSessionCacheTerminal(ctx context.Context, w kernel.Work, args []any) (uint64, error) {
	rows, err := w.Query(ctx, lockProviderDeletionSettlementSessionCacheSQL, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var revision int64
	var projection, source, session, checkpoint, command []byte
	if !rows.Next() || rows.Scan(&revision, &projection, &source, &session, &checkpoint, &command) != nil || rows.Next() || rows.Err() != nil {
		return 0, identity.UnavailableError{}
	}
	cache := p.service.deletionSessionCache
	if cache == nil || revision <= 0 || len(source) != 32 || !bytes.Equal(source, session) ||
		!bytes.Equal(projection, cache.digest[:]) || len(checkpoint) != 16 || !bytes.Equal(checkpoint, command) {
		return 0, identity.UnavailableError{}
	}
	return uint64(revision), nil
}

// The SSO producer already authenticated the exact initial rotation and its
// retirement before signing. Recheck that retained command by key and confirm
// the selected tombstone still has no installed credential.
const lockProviderDeletionSettlementOIDCRetirementSQL = `SELECT j.command_id
 FROM sso_providers.providers p JOIN identity.commands j ON j.command_id=$6 AND j.tenant_id=p.tenant_id
 AND j.purpose='identity.sso.provider-deletion.retire-oidc-credential' AND j.state='committed' AND j.command_plan IS NOT NULL
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.deletion_cascade_id=$4
 AND $5::numeric=1 AND p.protocol='oidc' AND p.metadata_version=3 AND p.enablement_credential_generation IS NULL
 AND NOT EXISTS(SELECT 1 FROM sso_providers.credentials k WHERE (k.tenant_id,k.organization_id,k.provider_id)=(p.tenant_id,p.organization_id,p.provider_id))
 FOR SHARE OF p,j`

func (p *providerDeletionSessionAckPhase) settlementOIDCRetirement(ctx context.Context, w kernel.Work, args []any, retirement []byte) error {
	if len(retirement) != 16 {
		return identity.UnavailableError{}
	}
	rows, err := w.Query(ctx, lockProviderDeletionSettlementOIDCRetirementSQL, append(append([]any{}, args...), retirement)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var command []byte
	if !rows.Next() || rows.Scan(&command) != nil || rows.Next() || rows.Err() != nil || !bytes.Equal(command, retirement) {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) settlementAuthorizationCacheLineage(proof providerDeletionSettlementSignedProof,
	upstream identity.CommandID,
) (uint64, error) {
	if proof.epoch == nil || len(proof.source) != 16 || base64.RawURLEncoding.EncodeToString(proof.source) != string(upstream) {
		return 0, identity.UnavailableError{}
	}
	epoch, err := strconv.ParseUint(*proof.epoch, 10, 64)
	if err != nil || epoch == 0 || strconv.FormatUint(epoch, 10) != *proof.epoch || epoch > p.admission.organization.Version {
		return 0, identity.UnavailableError{}
	}
	if p.settlementAuthProjection == ([32]byte{}) || !bytes.Equal(proof.projection, p.settlementAuthProjection[:]) {
		return 0, identity.UnavailableError{}
	}
	return epoch, nil
}
