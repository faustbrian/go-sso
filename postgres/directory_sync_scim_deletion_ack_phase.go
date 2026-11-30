package postgres

import (
	"context"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

type directorySCIMDeletionAcknowledgementPhase struct {
	service  *DirectorySyncService
	source   *scimpostgres.ManagedDirectoryStartSource
	deletion scimpostgres.ConnectionDeletionBulkScope
	admin    providerAdmission
	binding  identity.CommandBinding
	command  identity.Command
	counter  kernel.CommandCounterPlan
}

func directorySCIMDeletionAcknowledgementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion-acknowledge",
		SchemaID: "sso-directory-sync-scim-deletion-ack-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

func (*directorySCIMDeletionAcknowledgementPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion-acknowledge", Version: 1}
}

func (*directorySCIMDeletionAcknowledgementPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{directorySCIMDeletionAcknowledgementOperation()}
}

func (p *directorySCIMDeletionAcknowledgementPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Operation: directorySCIMDeletionAcknowledgementOperation(), Contributor: p.Descriptor()}
}

func (*directorySCIMDeletionAcknowledgementPhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "sso.directory_sync.scim_deletion_acknowledged.v1", AfterVersion: 1}
}

func (p *directorySCIMDeletionAcknowledgementPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	spec, ok := c.Feature()
	if !ok || c != p.command || spec.Binding != p.binding || spec.Operation != directorySCIMDeletionAcknowledgementOperation() ||
		plan.Feature == nil || *plan.Feature != p.registration() || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() ||
		plan.SubjectType != "directory_sync" || plan.CommandCounters == nil || *plan.CommandCounters != p.counter ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != spec.Operation.OperationID || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	return nil
}

const directoryRetirementLockProviderSQL = `SELECT true FROM sso_providers.providers
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 FOR NO KEY UPDATE`

const directoryRetirementHasOpenWorkSQL = `SELECT EXISTS(SELECT 1 FROM sso_providers.directory_sync_generations
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4
 AND state IN ('running','reconciling','canceling'))`

const directoryAckInsertRetirementSQL = `INSERT INTO sso_providers.directory_sync_source_retirements
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 VALUES ($1,$2,$3,$4,$5,$6::numeric,$7,$8,$9,$10) ON CONFLICT DO NOTHING`

const directoryRetirementProofSQL = `SELECT applied_command_id,acknowledgement,key_version,occurred_at
 FROM sso_providers.directory_sync_source_retirements WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
 AND connection_id=$4 AND cascade_id=$5 AND generation=$6::numeric`

func (p *directorySCIMDeletionAcknowledgementPhase) proofArgs() []any {
	d := p.deletion
	c := d.Connection
	return []any{string(c.TenantID), string(c.OrganizationID), string(c.ProviderID), string(c.ProviderConnectionID),
		string(d.CascadeID), strconv.FormatUint(d.Generation, 10)}
}

type directoryRetirementRows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}

func readDirectoryRetirementFlag(rows directoryRetirementRows) (value, present bool, err error) {
	defer rows.Close()
	if !rows.Next() {
		return false, false, rows.Err()
	}
	if err := rows.Scan(&value); err != nil {
		return false, false, err
	}
	if rows.Next() {
		return false, false, identity.UnavailableError{}
	}
	return value, true, rows.Err()
}

func (p *directorySCIMDeletionAcknowledgementPhase) fence(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	if err := requireProviderAdminSession(ctx, w, p, c, p.service.provider.config, p.admin, p.binding, true); err != nil {
		return err
	}
	// Keep admission's SCIM/provider lock order. Check open work in a fresh
	// statement after locking the provider; the legacy-writer trigger takes
	// SHARE on this same row before checking for a committed retirement.
	if err := p.source.RequirePendingDeletionForAcknowledgement(ctx, w, p, c, p.deletion); err != nil {
		return err
	}
	args := p.proofArgs()
	rows, err := w.Query(ctx, directoryRetirementLockProviderSQL, args[:3]...)
	if err != nil {
		return err
	}
	locked, present, err := readDirectoryRetirementFlag(rows)
	if err != nil {
		return err
	}
	if !present || !locked {
		return identity.ForbiddenError{}
	}
	rows, err = w.Query(ctx, directoryRetirementHasOpenWorkSQL, args[:4]...)
	if err != nil {
		return err
	}
	open, present, err := readDirectoryRetirementFlag(rows)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	if open {
		return identity.ConflictError{}
	}
	return nil
}

func (p *directorySCIMDeletionAcknowledgementPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := p.fence(ctx, w, c); err != nil {
		return zero, err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	keys := p.service.scimDeletionAcknowledgements
	ack, err := identity.SealLifecycleAcknowledgementV1(p.proofSpec(at), keys.Keys[keys.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != keys.CurrentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	count, err := w.Exec(ctx, directoryAckInsertRetirementSQL,
		append(p.proofArgs(), string(p.binding.CommandID), wire, int64(keys.CurrentKeyVersion), at)...)
	if err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: directorySCIMDeletionAcknowledgementOperation(), AfterVersion: 1}, nil
}

func (p *directorySCIMDeletionAcknowledgementPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.fence(ctx, w, c); err != nil {
		return err
	}
	rows, err := w.Query(ctx, directoryRetirementProofSQL, p.proofArgs()...)
	if err != nil {
		return err
	}
	proof, present, err := p.readProof(rows)
	if err != nil || !present || proof.CommandID != p.binding.CommandID {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *directorySCIMDeletionAcknowledgementPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if b, f, l, err := w.FeatureScope(p); err != nil || b != p.binding || f != p.registration() || l != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, directoryRetirementProofSQL, p.proofArgs()...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	proof, present, err := p.readProof(rows)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !present || proof.CommandID != p.binding.CommandID {
		return kernel.RecoveryNotCommitted, nil
	}
	return kernel.RecoveryCommitted, nil
}

func (p *directorySCIMDeletionAcknowledgementPhase) proofSpec(at time.Time) identity.LifecycleAcknowledgementSpecV1 {
	return identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(p.deletion.CascadeID), Generation: p.deletion.Generation,
		ConsumerID: "sso", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: p.deletion.TriggerEventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}
}

func (p *directorySCIMDeletionAcknowledgementPhase) readProof(rows directoryRetirementRows) (DirectorySyncSCIMDeletionAcknowledgement, bool, error) {
	defer rows.Close()
	var zero DirectorySyncSCIMDeletionAcknowledgement
	if !rows.Next() {
		return zero, false, rows.Err()
	}
	var commandID string
	var wire []byte
	var version int64
	var at time.Time
	defer func() { clear(wire) }()
	if err := rows.Scan(&commandID, &wire, &version, &at); err != nil || rows.Next() || rows.Err() != nil || version <= 0 || version > math.MaxUint32 {
		return zero, false, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(commandID)
	if err != nil {
		return zero, false, identity.UnavailableError{}
	}
	key := p.service.scimDeletionAcknowledgements.Keys[uint32(version)]
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, false, identity.UnavailableError{}
	}
	s := p.proofSpec(at)
	r := ack.Record()
	if r.CascadeID != s.CascadeID || r.Generation != s.Generation || r.ConsumerID != s.ConsumerID || r.ContractVersion != s.ContractVersion ||
		r.EventProfile != s.EventProfile || r.EventID != s.EventID || r.EventSchemaMajor != s.EventSchemaMajor || r.EventSchemaMinor != s.EventSchemaMinor ||
		r.CheckpointVersion != s.CheckpointVersion || r.MutationVersion != s.MutationVersion || r.Status != s.Status || r.LimitationCode != s.LimitationCode ||
		r.OccurredAtMicroseconds != s.OccurredAtMicroseconds || r.EvidenceKeyVersion != uint32(version) {
		return zero, false, identity.UnavailableError{}
	}
	return DirectorySyncSCIMDeletionAcknowledgement{CommandID: id, Acknowledgement: ack}, true, nil
}
