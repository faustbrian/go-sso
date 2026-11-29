package postgres

import (
	"context"
	"encoding/base64"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const lockProviderDeletionAuthorizationConsumerApplicationSQL = selectProviderDeletionAuthorizationConsumerApplicationSQL +
	` FOR UPDATE OF u FOR SHARE OF p,c,e`

const recoverProviderDeletionAuthorizationConsumerApplicationSQL = selectProviderDeletionAuthorizationConsumerApplicationSQL +
	` FOR SHARE OF p,c,e,u`

const updateProviderDeletionAuthorizationConsumerApplicationSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$5,applied_at=$6,authorization_ack_batch_command_id=$7,
 authorization_ack_key_version=$8,authorization_acknowledgement=$9
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='authorization' AND state='pending'
 AND contract_version=$3 AND contract_fingerprint=$4`

func readProviderDeletionAuthorizationConsumerRows(rows *kernel.WorkRows, err error) (storedProviderDeletionAuthorizationConsumer, error) {
	var stored storedProviderDeletionAuthorizationConsumer
	if err != nil {
		return stored, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return stored, err
		}
		return stored, identity.ConflictError{}
	}
	if err := stored.scan(rows); err != nil {
		return stored, err
	}
	if rows.Next() || rows.Err() != nil {
		return stored, identity.UnavailableError{}
	}
	return stored, nil
}

func (p *providerDeletionSessionAckPhase) applyAuthorizationReceipt(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	stored, err := readProviderDeletionAuthorizationConsumerRows(w.Query(ctx, lockProviderDeletionAuthorizationConsumerApplicationSQL, p.authorizationApplicationArgs()...))
	defer clear(stored.wire)
	if err != nil {
		return zero, err
	}
	evidence := p.authorizationApplication
	if !stored.pending() || !stored.matchesSource(p.orgRoles.scope) || stored.event != evidence.event {
		return zero, identity.ConflictError{}
	}
	if err := p.lockAuthorizationOrganizationSource(ctx, w); err != nil {
		return zero, err
	}
	receipt := evidence.receipt
	applied, appliedErr := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	batch, batchErr := base64.RawURLEncoding.Strict().DecodeString(string(receipt.CommandID))
	if appliedErr != nil || batchErr != nil || len(applied) != 16 || len(batch) != 16 {
		return zero, identity.UnavailableError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	selected := p.service.deletion.ConsumerContracts[providerDeletionAuthorizationConsumerID]
	keys := p.service.deletionAuthorizationAck
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: p.scope.CascadeID, Generation: p.scope.Generation, ConsumerID: providerDeletionAuthorizationConsumerID,
		ContractVersion: selected.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: evidence.event,
		EventSchemaMajor: 1, CheckpointVersion: receipt.Result.Revision, MutationVersion: receipt.Result.Revision,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro(),
	}, keys.Keys[keys.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != keys.CurrentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	n, err := w.Exec(ctx, updateProviderDeletionAuthorizationConsumerApplicationSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(selected.Version), selected.Fingerprint[:], applied, now, batch, int64(keys.CurrentKeyVersion), wire)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	transition := p.transition()
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) recoverAuthorizationReceipt(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	stored, err := readProviderDeletionAuthorizationConsumerRows(w.Query(ctx, recoverProviderDeletionAuthorizationConsumerApplicationSQL, p.authorizationApplicationArgs()...))
	defer clear(stored.wire)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !stored.matchesSource(p.orgRoles.scope) || stored.event != p.authorizationApplication.event {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if err := p.recoverAuthorizationOrganizationSource(ctx, w); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if stored.pending() {
		return kernel.RecoveryNotCommitted, nil
	}
	if _, err := p.verifyAuthorizationApplication(stored); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}

func (p *providerDeletionSessionAckPhase) verifyAuthorizationApplication(stored storedProviderDeletionAuthorizationConsumer) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	e := p.authorizationApplication
	if stored.state != "applied" || !stored.matchesSource(p.orgRoles.scope) || stored.event != e.event ||
		stored.at == nil || stored.at.IsZero() || stored.keyVersion == nil || *stored.keyVersion <= 0 || *stored.keyVersion > math.MaxUint32 ||
		base64.RawURLEncoding.EncodeToString(stored.command) != string(p.binding.CommandID) ||
		base64.RawURLEncoding.EncodeToString(stored.batch) != string(e.receipt.CommandID) {
		return zero, identity.UnavailableError{}
	}
	version := uint32(*stored.keyVersion)
	ack, err := identity.ParseLifecycleAcknowledgementV1(stored.wire, p.service.deletionAuthorizationAck.Keys[version])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	selected := p.service.deletion.ConsumerContracts[providerDeletionAuthorizationConsumerID]
	if r.CascadeID != p.scope.CascadeID || r.Generation != p.scope.Generation || r.ConsumerID != providerDeletionAuthorizationConsumerID ||
		r.ContractVersion != selected.Version || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != e.event ||
		r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 || r.CheckpointVersion != e.receipt.Result.Revision ||
		r.MutationVersion != e.receipt.Result.Revision || r.Status != identity.LifecycleAcknowledgementApplied ||
		r.OccurredAtMicroseconds != stored.at.UnixMicro() || r.EvidenceKeyVersion != version {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}
