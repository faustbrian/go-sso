package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const lockProviderDeletionSessionCacheCheckpointScopeSQL = `SELECT true
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers session_consumer
  ON (session_consumer.cascade_id,session_consumer.generation)=(c.cascade_id,c.generation)
 JOIN sso_providers.provider_deletion_consumers cache_consumer
  ON (cache_consumer.cascade_id,cache_consumer.generation)=(c.cascade_id,c.generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1
 AND session_consumer.consumer_id='identity/session' AND session_consumer.state='applied'
 AND session_consumer.contract_version=$7 AND session_consumer.contract_fingerprint=$8 AND session_consumer.session_ack_digest=$9
 AND cache_consumer.consumer_id='identity/session/valkey' AND cache_consumer.state='pending'
 AND cache_consumer.contract_version=$10 AND cache_consumer.contract_fingerprint=$11
 FOR SHARE OF p,c,e,session_consumer,cache_consumer`

const createProviderDeletionSessionCacheProgressSQL = `INSERT INTO sso_providers.provider_deletion_session_cache_progress
 (cascade_id,generation,projection_digest,session_ack_digest,revision,after_issuance,invalidated_count,exhausted,last_command_id)
 VALUES($1,$2::numeric,$3,$4,1,$5,$6,$7,$8) ON CONFLICT DO NOTHING`

const updateProviderDeletionSessionCacheProgressSQL = `UPDATE sso_providers.provider_deletion_session_cache_progress
 SET revision=$5,after_issuance=$6,invalidated_count=$7,exhausted=$8,last_command_id=$9
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session/valkey'
 AND projection_digest=$3 AND session_ack_digest=$4 AND revision=$10
 AND after_issuance IS NOT DISTINCT FROM $11::bytea AND invalidated_count=$12 AND NOT exhausted`

func (p *providerDeletionSessionCheckpointPhase) lockCacheCheckpointScope(ctx context.Context, w kernel.Work) error {
	cache := p.service.deletionSessionCache
	if cache == nil || cache.digest != p.cache.projection {
		return identity.ForbiddenError{}
	}
	selected := p.service.deletion.ConsumerContracts["identity/session/valkey"]
	session := p.service.deletion.ConsumerContracts["identity/session"]
	rows, err := w.Query(ctx, lockProviderDeletionSessionCacheCheckpointScopeSQL,
		string(p.binding.TenantID), p.service.updateOrganization, string(p.provider), p.rawCascade, strconv.FormatUint(p.generation, 10),
		providerDeletionRequested, int64(session.Version), session.Fingerprint[:], p.cache.sessionAck[:], int64(selected.Version), selected.Fingerprint[:])
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var exact bool
	if err := rows.Scan(&exact); err != nil {
		return err
	}
	if !exact || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func cacheCheckpointCommandBytes(id identity.CommandID) ([]byte, error) {
	if id == "" {
		return nil, nil
	}
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return nil, identity.ForbiddenError{}
	}
	return base64.RawURLEncoding.Strict().DecodeString(string(id))
}

// Only a confirmed cache prefix reaches native Work. This transaction locks
// the applied session and exact pending cache contract before persisting its
// own monotone cursor; it never calls or tries to roll back Valkey.
func (p *providerDeletionSessionCheckpointPhase) applyCacheCheckpoint(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := p.lockCacheCheckpointScope(ctx, w); err != nil {
		return zero, err
	}
	command, err := cacheCheckpointCommandBytes(p.binding.CommandID)
	if err != nil || len(command) != 16 {
		return zero, identity.ForbiddenError{}
	}
	after, err := cacheCheckpointCommandBytes(p.after.After)
	if err != nil {
		return zero, err
	}
	generation := strconv.FormatUint(p.generation, 10)
	n, err := checkpointBigints(p.after.Revision, p.after.SettledCount, p.before.Revision, p.before.SettledCount)
	if err != nil {
		return zero, err
	}
	var affected int64
	if p.before.Revision == 0 {
		affected, err = w.Exec(ctx, createProviderDeletionSessionCacheProgressSQL, p.rawCascade, generation,
			p.cache.projection[:], p.cache.sessionAck[:], after, n[1], p.after.Exhausted, command)
	} else {
		before, err := cacheCheckpointCommandBytes(p.before.After)
		if err != nil {
			return zero, err
		}
		affected, err = w.Exec(ctx, updateProviderDeletionSessionCacheProgressSQL, p.rawCascade, generation,
			p.cache.projection[:], p.cache.sessionAck[:], n[0], after, n[1], p.after.Exhausted,
			command, n[2], before, n[3])
		if err != nil {
			return zero, err
		}
	}
	if err != nil {
		return zero, err
	}
	if affected != 1 {
		return zero, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: p.before.Revision, AfterVersion: p.after.Revision}, nil
}

func (p *providerDeletionSessionCheckpointPhase) recoverCacheCheckpoint(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	rows, err := w.Query(ctx, selectProviderDeletionSessionCacheProgressSQL+" FOR SHARE", p.rawCascade, strconv.FormatUint(p.generation, 10))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		if p.before == (ProviderDeletionSessionSettlementProgress{}) {
			return kernel.RecoveryNotCommitted, nil
		}
		return kernel.RecoveryUnknown, nil
	}
	var stored storedProviderDeletionSessionCacheProgress
	if err := stored.scan(rows); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	current, err := stored.progress(*p.cache)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	command, err := cacheCheckpointCommandBytes(p.binding.CommandID)
	if err != nil || len(command) != 16 {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if current == p.after && bytes.Equal(command, stored.command) {
		return kernel.RecoveryCommitted, nil
	}
	if current != p.before || bytes.Equal(command, stored.command) {
		return kernel.RecoveryUnknown, nil
	}
	return kernel.RecoveryNotCommitted, nil
}
