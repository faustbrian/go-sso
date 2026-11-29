package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// WithProviderDeletionSessionConsumerApplication opts into the provider-side
// application of durable session receipts. Install both phases of the owner
// migration first. No other consumer or provider finalization is enabled.
func (s *ProviderService) WithProviderDeletionSessionConsumerApplication() (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletionSessionAck == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.applyDeletionSessionAck = true
	return &selected, nil
}

// ProviderDeletionSessionConsumerApplicationResult reports the native command
// and, only after a committed verified read-back, the applied receipt reference.
type ProviderDeletionSessionConsumerApplicationResult struct {
	Command                  identity.CommandResult
	AcknowledgementCommandID identity.CommandID
	AppliedAt                time.Time
}

// ApplyProviderDeletionSessionAcknowledgement closes only the exact session
// consumer of a pending provider deletion. It takes no caller-supplied receipt.
// A missing session receipt is a conflict without reserving a command. Failed
// selects an exact proved noncommit by the same operator, not an unknown result.
func (s *ProviderService) ApplyProviderDeletionSessionAcknowledgement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionSessionConsumerApplicationResult, error) {
	var out ProviderDeletionSessionConsumerApplicationResult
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
	if !s.applyDeletionSessionAck {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.ObserveProviderDeletionSessionSourceManifest(ctx, provider, cascade, generation); err != nil {
		return out, err
	}
	store, err := sessionpg.NewRepository(s.pool, s.config.Session)
	if err != nil {
		return out, providerError(ctx, err)
	}
	scope := sessionpg.SSOProviderDeletionAcknowledgementScope{
		OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: parsed, Generation: generation,
	}
	// Avoid reserving a command while the asynchronous session owner is still
	// working. Apply does not trust this observation: it verifies under Work.
	observed, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, s.authentication.TenantID, scope, s.deletionSessionAck.Keys)
	if errors.Is(err, sessionpg.ErrRecordAbsent) {
		return out, sso.ErrConflict
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	p := providerDeletionSessionAckPhase{service: s, store: store, admission: admission, raw: raw,
		failed: failed, scope: scope, applyReceipt: true}
	out.Command, err = p.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSessionConsumerApplicationResult{}, err
	}
	var applied storedProviderDeletionSessionApplication
	if err := applied.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSessionApplicationSQL, p.applicationArgs()...)); err != nil {
		return out, providerError(ctx, err)
	}
	commandID, ackID, digest, at, ok := applied.metadata()
	if !ok || commandID != out.Command.Binding.CommandID || ackID != observed.CommandID || digest != observed.Acknowledgement.Record().Digest {
		return out, sso.ErrUnavailable
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSessionConsumerApplicationResult{}, err
	}
	out.AcknowledgementCommandID, out.AppliedAt = ackID, at
	return out, nil
}

const updateProviderDeletionSessionApplicationSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$5,session_ack_command_id=$6,session_ack_digest=$7,applied_at=$8
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session' AND state='pending'
 AND contract_version=$3 AND contract_fingerprint=$4`

func (p *providerDeletionSessionAckPhase) applySessionReceipt(ctx context.Context, w kernel.Work, c identity.Command,
	evidence providerDeletionSessionAcknowledgementEvidence, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	read, err := p.store.ObserveSSOProviderDeletionAcknowledgementInWork(ctx, w, p, c, p.scope, keys)
	if errors.Is(err, sessionpg.ErrRecordAbsent) {
		return zero, identity.ConflictError{}
	}
	if err != nil {
		return zero, err
	}
	contract := p.service.deletion.ConsumerContracts["identity/session"]
	ack := read.Acknowledgement.Record()
	if ack.ContractVersion != contract.Version || ack.EventID != evidence.EventID ||
		ack.EventSchemaMajor != evidence.EventSchemaMajor || ack.EventSchemaMinor != evidence.EventSchemaMinor ||
		read.SPRevision != evidence.SPRevision || read.IDPRevision != evidence.IDPRevision {
		return zero, identity.ForbiddenError{}
	}
	command, commandErr := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	issued, receiptErr := base64.RawURLEncoding.Strict().DecodeString(string(read.CommandID))
	if commandErr != nil || receiptErr != nil || len(command) != 16 || len(issued) != 16 || bytes.Equal(command, issued) {
		return zero, identity.UnavailableError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	affected, err := w.Exec(ctx, updateProviderDeletionSessionApplicationSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(contract.Version), contract.Fingerprint[:], command, issued, ack.Digest[:], now)
	if err != nil {
		return zero, err
	}
	if affected != 1 {
		return zero, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: 0, AfterVersion: 1}, nil
}

const selectProviderDeletionSessionApplicationSQL = `SELECT u.state,u.applied_command_id,u.session_ack_command_id,u.session_ack_digest,u.applied_at
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1
 AND u.consumer_id='identity/session' AND u.contract_version=$7 AND u.contract_fingerprint=$8`

func (p *providerDeletionSessionAckPhase) applicationArgs() []any {
	return p.service.sessionApplicationScopeArgs(p.scope, p.raw)
}

func (s *ProviderService) sessionApplicationScopeArgs(scope sessionpg.SSOProviderDeletionAcknowledgementScope, raw []byte) []any {
	contract := s.deletion.ConsumerContracts["identity/session"]
	return []any{string(s.authentication.TenantID), scope.OrganizationID, scope.ProviderID, raw,
		strconv.FormatUint(scope.Generation, 10), providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:]}
}

type storedProviderDeletionSessionApplication struct {
	state                    string
	command, receipt, digest []byte
	at                       *time.Time
}

func (s *storedProviderDeletionSessionApplication) scan(row pgx.Row) error {
	return row.Scan(&s.state, &s.command, &s.receipt, &s.digest, &s.at)
}

func (s storedProviderDeletionSessionApplication) metadata() (identity.CommandID, identity.CommandID, [32]byte, time.Time, bool) {
	var digest [32]byte
	if s.state != "applied" || len(s.command) != 16 || len(s.receipt) != 16 || bytes.Equal(s.command, s.receipt) ||
		len(s.digest) != len(digest) || s.at == nil || s.at.IsZero() {
		return "", "", digest, time.Time{}, false
	}
	command, commandErr := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(s.command))
	receipt, receiptErr := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(s.receipt))
	copy(digest[:], s.digest)
	return command, receipt, digest, s.at.UTC(), commandErr == nil && receiptErr == nil && digest != ([32]byte{})
}

func (p *providerDeletionSessionAckPhase) recoverSessionReceiptApplication(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	rows, err := w.Query(ctx, selectProviderDeletionSessionApplicationSQL+" FOR SHARE OF p,c,u,e", p.applicationArgs()...)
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
	var applied storedProviderDeletionSessionApplication
	if err := applied.scan(rows); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if applied.state == "pending" && applied.command == nil && applied.receipt == nil && applied.digest == nil && applied.at == nil {
		return kernel.RecoveryNotCommitted, nil
	}
	if command, _, _, _, ok := applied.metadata(); !ok || command != p.binding.CommandID {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
