package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type providerDeletionSessionCacheConsumerEvidence struct {
	projection, sessionAck [32]byte
	checkpoint             providerDeletionSessionCacheTerminalCheckpoint
}

type providerDeletionSessionCacheTerminalCheckpoint struct {
	event     string
	revision  uint64
	commandID identity.CommandID
}

func (e *providerDeletionSessionCacheConsumerEvidence) fields() []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "cache.projection", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: e.projection[:]}},
		{Name: "cache.session-ack", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: e.sessionAck[:]}},
		{Name: "cache.checkpoint-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: e.checkpoint.revision}},
		{Name: "cache.checkpoint-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(e.checkpoint.commandID)}},
		{Name: "cache.trigger-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: e.checkpoint.event}},
	}
}

type storedProviderDeletionSessionCacheConsumer struct {
	state, event              string
	command, wire, checkpoint []byte
	at                        *time.Time
	keyVersion                *int64
	revision                  int64
}

func (s *storedProviderDeletionSessionCacheConsumer) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&s.state, &s.command, &s.at, &s.keyVersion, &s.wire, &s.event, &s.revision, &s.checkpoint)
}

func (s storedProviderDeletionSessionCacheConsumer) checkpointEvidence() (providerDeletionSessionCacheTerminalCheckpoint, error) {
	var zero providerDeletionSessionCacheTerminalCheckpoint
	if len(s.event) != 64 || s.revision <= 0 || len(s.checkpoint) != 16 {
		return zero, identity.UnavailableError{}
	}
	var event [32]byte
	n, err := hex.Decode(event[:], []byte(s.event))
	if err != nil || n != len(event) || event == ([32]byte{}) || hex.EncodeToString(event[:]) != s.event {
		return zero, identity.UnavailableError{}
	}
	command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(s.checkpoint))
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	return providerDeletionSessionCacheTerminalCheckpoint{event: s.event, revision: uint64(s.revision), commandID: command}, nil
}

func (s storedProviderDeletionSessionCacheConsumer) pending() bool {
	return s.state == "pending" && s.command == nil && s.wire == nil && s.keyVersion == nil && s.at == nil
}

func (p *providerDeletionSessionAckPhase) matchesCacheCheckpoint(s storedProviderDeletionSessionCacheConsumer) bool {
	checkpoint, err := s.checkpointEvidence()
	return err == nil && checkpoint == p.cache.checkpoint
}

func (p *providerDeletionSessionAckPhase) verifyCacheApplication(s storedProviderDeletionSessionCacheConsumer) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if s.state != "applied" || len(s.command) != 16 || s.at == nil || s.at.IsZero() || s.keyVersion == nil ||
		*s.keyVersion <= 0 || *s.keyVersion > math.MaxUint32 || base64.RawURLEncoding.EncodeToString(s.command) != string(p.binding.CommandID) {
		return zero, identity.UnavailableError{}
	}
	version := uint32(*s.keyVersion)
	key := p.service.deletionSessionAck.Keys[version]
	ack, err := identity.ParseLifecycleAcknowledgementV1(s.wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	selected := p.service.deletion.ConsumerContracts[providerDeletionSessionCacheConsumerID]
	if r.CascadeID != p.scope.CascadeID || r.Generation != p.scope.Generation || r.ConsumerID != providerDeletionSessionCacheConsumerID ||
		r.ContractVersion != selected.Version || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		r.EventID != p.cache.checkpoint.event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != p.cache.checkpoint.revision || r.MutationVersion != p.cache.checkpoint.revision ||
		r.Status != identity.LifecycleAcknowledgementApplied || r.OccurredAtMicroseconds != s.at.UnixMicro() || r.EvidenceKeyVersion != version {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

const lockProviderDeletionSessionCacheConsumerApplicationSQL = selectProviderDeletionSessionCacheConsumerApplicationSQL +
	` FOR UPDATE OF cache_consumer FOR SHARE OF p,c,e,session_consumer,progress`

const recoverProviderDeletionSessionCacheConsumerApplicationSQL = selectProviderDeletionSessionCacheConsumerApplicationSQL +
	` FOR SHARE OF p,c,e,session_consumer,cache_consumer,progress`

const updateProviderDeletionSessionCacheConsumerApplicationSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$5,applied_at=$6,cache_ack_key_version=$7,cache_acknowledgement=$8
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session/valkey' AND state='pending'
 AND contract_version=$3 AND contract_fingerprint=$4`

func readProviderDeletionSessionCacheConsumerRows(rows *kernel.WorkRows, err error) (storedProviderDeletionSessionCacheConsumer, error) {
	var stored storedProviderDeletionSessionCacheConsumer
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

func (p *providerDeletionSessionAckPhase) applyCacheReceipt(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	stored, err := readProviderDeletionSessionCacheConsumerRows(w.Query(ctx, lockProviderDeletionSessionCacheConsumerApplicationSQL, p.cacheApplicationArgs()...))
	defer clear(stored.wire)
	if err != nil {
		return zero, err
	}
	if !stored.pending() || !p.matchesCacheCheckpoint(stored) {
		return zero, identity.ConflictError{}
	}
	command, err := cacheCheckpointCommandBytes(p.binding.CommandID)
	if err != nil || len(command) != 16 {
		return zero, identity.UnavailableError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	selected := p.service.deletion.ConsumerContracts[providerDeletionSessionCacheConsumerID]
	keys := p.service.deletionSessionAck
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: p.scope.CascadeID, Generation: p.scope.Generation, ConsumerID: providerDeletionSessionCacheConsumerID,
		ContractVersion: selected.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: p.cache.checkpoint.event, EventSchemaMajor: 1, EventSchemaMinor: 0,
		CheckpointVersion: p.cache.checkpoint.revision, MutationVersion: p.cache.checkpoint.revision,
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
	n, err := w.Exec(ctx, updateProviderDeletionSessionCacheConsumerApplicationSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(selected.Version), selected.Fingerprint[:], command, now, int64(keys.CurrentKeyVersion), wire)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	transition := p.transition()
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) recoverCacheReceipt(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	stored, err := readProviderDeletionSessionCacheConsumerRows(w.Query(ctx, recoverProviderDeletionSessionCacheConsumerApplicationSQL, p.cacheApplicationArgs()...))
	defer clear(stored.wire)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !p.matchesCacheCheckpoint(stored) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if stored.pending() {
		return kernel.RecoveryNotCommitted, nil
	}
	if _, err := p.verifyCacheApplication(stored); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}
