package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSCIMAcknowledgementConfig selects the terminal batch signer
// and retained verification keys. Preserve keys while receipts can be replayed.
type ProviderDeletionSCIMAcknowledgementConfig struct {
	CurrentKeyVersion uint32
	Keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format redacts the signing configuration.
func (ProviderDeletionSCIMAcknowledgementConfig) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.postgres.ProviderDeletionSCIMAcknowledgementConfig(redacted)"))
}

// MarshalJSON refuses to serialize the signing configuration.
func (ProviderDeletionSCIMAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionSCIMAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// WithProviderDeletionSCIMConsumerApplication selects bounded SCIM settlement
// and signing on the existing retirement adapter. Install both phases of the
// SCIM consumer migration before calling the batch API.
func (s *ProviderService) WithProviderDeletionSCIMConsumerApplication(c ProviderDeletionSCIMAcknowledgementConfig) (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletion == nil || s.deletionSCIM == nil || !c.valid() {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	c.Keys = maps.Clone(c.Keys)
	selected.deletionSCIMAck = &c
	return &selected, nil
}

func (c ProviderDeletionSCIMAcknowledgementConfig) valid() bool {
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if c.CurrentKeyVersion == 0 || len(c.Keys) > 64 || c.Keys[c.CurrentKeyVersion] == missing {
		return false
	}
	for version, key := range c.Keys {
		if version == 0 || key == missing {
			return false
		}
	}
	return true
}

type storedProviderDeletionSCIMConsumer struct {
	sourceVersion uint64
	event         string
	state         string
	command       []byte
	at            *time.Time
	keyVersion    *int64
	wire          []byte
}

const selectProviderDeletionSCIMConsumerSQL = `SELECT c.aggregate_version::text,c.trigger_event_id,u.state,
 u.applied_command_id,u.applied_at,u.scim_ack_key_version,u.scim_acknowledgement` + providerDeletionSCIMSourceScopeSQL

const lockProviderDeletionSCIMConsumerSQL = selectProviderDeletionSCIMConsumerSQL + ` FOR UPDATE OF u FOR SHARE OF p,c,e`

// Validation preserves the existing physical constraint identity. Also verify
// it now includes the SCIM proof column so that the old constraint alone
// cannot enable a batch between migration phases.
const providerDeletionSCIMProofGuardSQL = providerDeletionAuthorizationSourceRetentionSQL + ` AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey)
 WHERE c.conrelid='sso_providers.provider_deletion_consumers'::regclass
 AND c.conname='provider_deletion_consumers_authorization_application_check' AND a.attname='scim_acknowledgement' AND NOT a.attisdropped)`

const updateProviderDeletionSCIMConsumerSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$5,applied_at=$6,scim_ack_key_version=$7,scim_acknowledgement=$8
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='scim' AND state='pending'
 AND contract_version=$3 AND contract_fingerprint=$4`

func readProviderDeletionSCIMConsumer(row interface{ Scan(...any) error }) (storedProviderDeletionSCIMConsumer, error) {
	var stored storedProviderDeletionSCIMConsumer
	var version string
	if err := row.Scan(&version, &stored.event, &stored.state, &stored.command, &stored.at, &stored.keyVersion, &stored.wire); err != nil {
		return stored, err
	}
	parsed, err := strconv.ParseUint(version, 10, 64)
	if err != nil || parsed < 2 || strconv.FormatUint(parsed, 10) != version {
		return stored, identity.UnavailableError{}
	}
	stored.sourceVersion = parsed
	return stored, nil
}

func (p *providerDeletionSessionAckPhase) requireSCIMSettlementConsumer(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, providerDeletionSCIMProofGuardSQL)
	if err != nil {
		return err
	}
	var guarded bool
	if !rows.Next() || rows.Scan(&guarded) != nil || rows.Next() || rows.Err() != nil || !guarded {
		rows.Close()
		return identity.UnavailableError{}
	}
	rows.Close()
	rows, err = w.Query(ctx, lockProviderDeletionSCIMConsumerSQL, p.scimRetirementArgs()...)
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
	stored, err := readProviderDeletionSCIMConsumer(rows)
	defer clear(stored.wire)
	if err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	work := p.scimSettlement
	if stored.sourceVersion != work.sourceVersion || stored.event != work.event {
		return identity.ForbiddenError{}
	}
	if work.progress.Exhausted {
		_, err := p.verifySCIMConsumer(stored, work.progress)
		return err
	}
	if stored.state != "pending" || stored.command != nil || stored.at != nil || stored.keyVersion != nil || stored.wire != nil {
		return identity.ConflictError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) applySCIMConsumer(ctx context.Context, w kernel.Work, progress scimpg.SSOProviderConnectionSettlementProgress) error {
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(progress.CommandID))
	if err != nil || len(command) != 16 || progress.CommandID != p.binding.CommandID || !progress.Exhausted {
		return identity.UnavailableError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	keys := p.service.deletionSCIMAck
	contract := p.service.deletion.ConsumerContracts["scim"]
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: p.scope.CascadeID, Generation: p.scope.Generation, ConsumerID: "scim", ContractVersion: contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: p.scimSettlement.event, EventSchemaMajor: 1,
		CheckpointVersion: progress.Revision, MutationVersion: progress.Revision, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro(),
	}, keys.Keys[keys.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != keys.CurrentKeyVersion {
		return identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return identity.UnavailableError{}
	}
	count, err := w.Exec(ctx, updateProviderDeletionSCIMConsumerSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(contract.Version), contract.Fingerprint[:], command, now, int64(keys.CurrentKeyVersion), wire)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) verifySCIMConsumer(stored storedProviderDeletionSCIMConsumer, progress scimpg.SSOProviderConnectionSettlementProgress) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if !progress.Exhausted || stored.state != "applied" || stored.sourceVersion != p.scimSettlement.sourceVersion || stored.event != p.scimSettlement.event ||
		stored.at == nil || stored.at.IsZero() || stored.keyVersion == nil || *stored.keyVersion <= 0 || *stored.keyVersion > math.MaxUint32 ||
		base64.RawURLEncoding.EncodeToString(stored.command) != string(progress.CommandID) || progress.CommandID != p.binding.CommandID {
		return zero, identity.UnavailableError{}
	}
	keyVersion := uint32(*stored.keyVersion)
	ack, err := identity.ParseLifecycleAcknowledgementV1(stored.wire, p.service.deletionSCIMAck.Keys[keyVersion])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	if r.CascadeID != p.scope.CascadeID || r.Generation != p.scope.Generation || r.ConsumerID != "scim" || r.ContractVersion != p.service.deletion.ConsumerContracts["scim"].Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != stored.event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != progress.Revision || r.MutationVersion != progress.Revision || r.Status != identity.LifecycleAcknowledgementApplied ||
		r.OccurredAtMicroseconds != stored.at.UnixMicro() || r.EvidenceKeyVersion != keyVersion {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}
