package postgres

import (
	"context"
	"errors"
	"strconv"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

type providerDeletionAuditWork struct {
	owner    *auditpg.IdentityContributor
	original providerDeletionAuditOriginal
	receipt  auditpg.SSOProviderDeletionAcknowledgementReceipt
	apply    bool
}

func (p *providerDeletionAuditWork) descriptor() kernel.ContributorDescriptor {
	if p.apply {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-audit-ack", Version: 1}
	}
	return auditpg.SSOProviderDeletionAcknowledgementDescriptor()
}

func (p *providerDeletionAuditWork) operation() identity.FeatureOperation {
	if p.apply {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-audit-ack",
			SchemaID: "sso-provider-deletion-apply-audit-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	}
	return auditpg.SSOProviderDeletionAcknowledgementOperation()
}

func (p *providerDeletionAuditWork) transition() kernel.LifecyclePlan {
	if p.apply {
		return kernel.LifecyclePlan{EventType: "sso.provider_audit.applied.v1", BeforeVersion: 0, AfterVersion: 1}
	}
	return auditpg.SSOProviderDeletionAcknowledgementTransition()
}

func (p *providerDeletionAuditWork) profile() string {
	if p.apply {
		return "sso/provider-deletion-apply-audit-ack/v1"
	}
	return "sso/provider-deletion-audit-ack/v1"
}

func (p *providerDeletionAuditWork) fields() []identity.FeatureField {
	fields := []identity.FeatureField{
		{Name: "audit.original-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.original.binding.CommandID)}},
		{Name: "audit.original-binding", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.original.digest[:]}},
		{Name: "audit.trigger-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.original.event}},
	}
	if !p.apply {
		return fields
	}
	signed := p.receipt.Acknowledgement.Record()
	return append(fields,
		identity.FeatureField{Name: "audit.receipt-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.receipt.CommandID)}},
		identity.FeatureField{Name: "audit.receipt-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: signed.Digest[:]}},
	)
}

func (p *providerDeletionSessionAckPhase) auditScope() auditpg.SSOProviderDeletionAcknowledgementScope {
	return auditpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: p.scope.OrganizationID, ProviderID: p.scope.ProviderID,
		CascadeID: p.scope.CascadeID, Generation: p.scope.Generation}
}

func (p *providerDeletionSessionAckPhase) matchesProviderDeletionAudit(receipt auditpg.SSOProviderDeletionAcknowledgementReceipt) bool {
	r := receipt.Acknowledgement.Record()
	return receipt.Acknowledgement.Valid() && receipt.OriginalCommandID == p.audit.original.binding.CommandID && receipt.BindingDigest == p.audit.original.digest &&
		r.EventID == p.audit.original.event && r.ContractVersion == p.service.deletion.ConsumerContracts["audit"].Version
}

const lockProviderDeletionAuditOriginalSQL = selectProviderDeletionAuditOriginalSQL + ` FOR SHARE OF p,c,e,u`
const lockProviderDeletionAuditApplicationOriginalSQL = selectProviderDeletionAuditOriginalSQL + ` FOR UPDATE OF u FOR SHARE OF p,c,e`

const selectProviderDeletionAuditApplicationSQL = `SELECT u.state,u.applied_command_id,u.audit_ack_command_id,u.audit_ack_digest,u.applied_at` + providerDeletionAuditScopeSQL
const recoverProviderDeletionAuditApplicationSQL = selectProviderDeletionAuditApplicationSQL + ` FOR SHARE OF p,c,e,u`

const updateProviderDeletionAuditApplicationSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$5,audit_ack_command_id=$6,audit_ack_digest=$7,applied_at=$8
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='audit' AND state='pending'
 AND contract_version=$3 AND contract_fingerprint=$4`

func (p *providerDeletionSessionAckPhase) writeProviderDeletionAudit(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	sql := lockProviderDeletionAuditOriginalSQL
	if p.audit.apply {
		sql = lockProviderDeletionAuditApplicationOriginalSQL
	}
	if err := p.checkProviderDeletionAuditOriginal(w.Query(ctx, sql, p.auditArgs()...)); err != nil {
		return zero, err
	}
	retained := p.service.deletionAuditAck
	if !p.audit.apply {
		return p.audit.owner.ApplySSOProviderDeletionAcknowledgement(ctx, w, p, c, p.auditScope(), auditpg.SSOProviderDeletionAcknowledgementEvidence{
			EventID: p.audit.original.event, EventSchemaMajor: 1, EventSchemaMinor: 0,
			ContractVersion: p.service.deletion.ConsumerContracts["audit"].Version,
			OriginalBinding: p.audit.original.binding, BindingDigest: p.audit.original.digest,
		}, retained.CurrentKeyVersion, retained.Keys[retained.CurrentKeyVersion])
	}
	receipt, err := p.audit.owner.ObserveSSOProviderDeletionAcknowledgementInWork(ctx, w, p, c, p.auditScope(), retained.Keys)
	if errors.Is(err, auditpg.ErrSSOProviderDeletionAcknowledgementAbsent) {
		return zero, identity.ConflictError{}
	}
	if err != nil {
		return zero, err
	}
	if !p.matchesProviderDeletionAudit(receipt) || receipt.CommandID != p.audit.receipt.CommandID ||
		receipt.Acknowledgement.Record() != p.audit.receipt.Acknowledgement.Record() {
		return zero, identity.ForbiddenError{}
	}
	return p.applyProviderDeletionAudit(ctx, w, receipt)
}

func (p *providerDeletionSessionAckPhase) checkProviderDeletionAuditOriginal(rows *kernel.WorkRows, err error) error {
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
	original, err := readProviderDeletionAuditOriginal(rows, p.binding.TenantID, sso.ProviderID(p.scope.ProviderID))
	if err != nil {
		return err
	}
	if original != p.audit.original || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) applyProviderDeletionAudit(ctx context.Context, w kernel.Work, receipt auditpg.SSOProviderDeletionAcknowledgementReceipt) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	command, err := cacheCheckpointCommandBytes(p.binding.CommandID)
	if err != nil || len(command) != 16 {
		return zero, identity.UnavailableError{}
	}
	owner, err := cacheCheckpointCommandBytes(receipt.CommandID)
	if err != nil || len(owner) != 16 || receipt.CommandID == p.binding.CommandID {
		return zero, identity.UnavailableError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	selected := p.service.deletion.ConsumerContracts["audit"]
	digest := receipt.Acknowledgement.Record().Digest
	n, err := w.Exec(ctx, updateProviderDeletionAuditApplicationSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(selected.Version), selected.Fingerprint[:], command, owner, digest[:], now)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	transition := p.transition()
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) recoverProviderDeletionAudit(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if !p.audit.apply {
		return p.audit.owner.RecoverSSOProviderDeletionAcknowledgement(ctx, w, p, p.auditScope(), p.service.deletionAuditAck.Keys)
	}
	rows, err := w.Query(ctx, recoverProviderDeletionAuditApplicationSQL, p.auditArgs()...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	var stored storedProviderDeletionSessionApplication
	if err := stored.scan(rows); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if stored.state == "pending" && stored.command == nil && stored.receipt == nil && stored.digest == nil && stored.at == nil {
		return kernel.RecoveryNotCommitted, nil
	}
	command, owner, digest, _, ok := stored.metadata()
	if !ok || command != p.binding.CommandID || owner != p.audit.receipt.CommandID || digest != p.audit.receipt.Acknowledgement.Record().Digest {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
