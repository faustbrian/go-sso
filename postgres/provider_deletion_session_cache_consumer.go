package postgres

import (
	"context"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

const providerDeletionSessionCacheConsumerID = "identity/session/valkey"

// WithProviderDeletionSessionCacheConsumerApplication opts into recording a
// signed receipt for the configured cache after its durable cursor exhausts.
// Install both phases of ProviderDeletionSessionCacheConsumerMigrationSource.
// This does not enable provider finalization or expose an HTTP route.
func (s *ProviderService) WithProviderDeletionSessionCacheConsumerApplication() (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletionSessionCache == nil || s.deletionSessionAck == nil || !s.applyDeletionSessionAck {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.applyDeletionSessionCache = true
	return &selected, nil
}

// ProviderDeletionSessionCacheConsumerApplicationResult only exposes a signed
// acknowledgement after the native application command is known committed.
type ProviderDeletionSessionCacheConsumerApplicationResult struct {
	Command         identity.CommandResult
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// ApplyProviderDeletionSessionCacheAcknowledgement signs and applies only the
// exact exhausted cache consumer in one native Work transaction. Repeating the
// same request after an unknown reply returns the original committed receipt.
// Failed selects a proved noncommit by the same operator, not an unknown reply.
// No cache or provider request is made, and the aggregate remains pending.
func (s *ProviderService) ApplyProviderDeletionSessionCacheAcknowledgement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionSessionCacheConsumerApplicationResult, error) {
	var out ProviderDeletionSessionCacheConsumerApplicationResult
	if ctx == nil || s == nil || s.pool == nil || !providerID(string(provider)) || generation == 0 {
		return out, sso.ErrInvalidInput
	}
	parsed, err := identity.ParseCascadeID(string(cascade))
	if err != nil {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(failed)); failed != "" && err != nil {
		return out, sso.ErrInvalidInput
	}
	if !s.applyDeletionSessionCache || s.deletionSessionCache == nil {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return out, err
	}
	target, err := s.openProviderDeletionSessionCacheScope(ctx, provider, cascade, parsed, generation, false)
	if err != nil {
		return out, err
	}
	projection, err := s.deletionSessionCache.invalidator.LifecycleProjectionDigest()
	if err != nil || projection != s.deletionSessionCache.digest {
		return out, sso.ErrUnavailable
	}
	phase := providerDeletionSessionAckPhase{
		service: s, admission: admission, raw: target.raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{
			OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: parsed, Generation: generation,
		},
		cache: &providerDeletionSessionCacheConsumerEvidence{projection: projection, sessionAck: target.sessionDigest},
	}
	var observed storedProviderDeletionSessionCacheConsumer
	err = observed.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSessionCacheConsumerApplicationSQL, phase.cacheApplicationArgs()...))
	defer clear(observed.wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, sso.ErrConflict
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	phase.cache.checkpoint, err = observed.checkpointEvidence()
	if err != nil {
		return out, providerError(ctx, err)
	}
	out.Command, err = phase.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSessionCacheConsumerApplicationResult{}, err
	}
	var committed storedProviderDeletionSessionCacheConsumer
	err = committed.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSessionCacheConsumerApplicationSQL, phase.cacheApplicationArgs()...))
	defer clear(committed.wire)
	if err != nil || !phase.matchesCacheCheckpoint(committed) {
		return out, sso.ErrUnavailable
	}
	ack, err := phase.verifyCacheApplication(committed)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSessionCacheConsumerApplicationResult{}, err
	}
	out.Acknowledgement = ack
	return out, nil
}

const selectProviderDeletionSessionCacheConsumerApplicationSQL = `SELECT cache_consumer.state,cache_consumer.applied_command_id,
 cache_consumer.applied_at,cache_consumer.cache_ack_key_version,cache_consumer.cache_acknowledgement,
 c.trigger_event_id,progress.revision,progress.last_command_id
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers session_consumer
  ON (session_consumer.cascade_id,session_consumer.generation)=(c.cascade_id,c.generation)
 JOIN sso_providers.provider_deletion_consumers cache_consumer
  ON (cache_consumer.cascade_id,cache_consumer.generation)=(c.cascade_id,c.generation)
 JOIN sso_providers.provider_deletion_session_cache_progress progress
  ON (progress.cascade_id,progress.generation,progress.consumer_id)=(c.cascade_id,c.generation,cache_consumer.consumer_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1
 AND session_consumer.consumer_id='identity/session' AND session_consumer.state='applied'
 AND session_consumer.contract_version=$7 AND session_consumer.contract_fingerprint=$8 AND session_consumer.session_ack_digest=$9
 AND cache_consumer.consumer_id='identity/session/valkey' AND cache_consumer.state IN ('pending','applied')
 AND cache_consumer.contract_version=$10 AND cache_consumer.contract_fingerprint=$11
 AND progress.projection_digest=$12 AND progress.session_ack_digest=$9 AND progress.exhausted`

func (p *providerDeletionSessionAckPhase) cacheApplicationArgs() []any {
	session := p.service.deletion.ConsumerContracts["identity/session"]
	selected := p.service.deletion.ConsumerContracts[providerDeletionSessionCacheConsumerID]
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested, int64(session.Version), session.Fingerprint[:],
		p.cache.sessionAck[:], int64(selected.Version), selected.Fingerprint[:], p.cache.projection[:]}
}
