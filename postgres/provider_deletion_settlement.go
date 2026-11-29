package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSettlementResult separates the native command outcome from
// the aggregate state. Only verified commit discloses Deleted and its event.
type ProviderDeletionSettlementResult struct {
	Command         identity.CommandResult
	Cascade         organization.LifecycleCascadeResult
	TerminalEventID string
}

// WithProviderDeletionSettlement selects generation-one settlement for the
// never-enabled static OIDC profile. Compose all nine owners and install both
// settlement migration phases first. It installs no HTTP route or scheduler.
func (s *ProviderService) WithProviderDeletionSettlement() (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletion == nil || s.deletionSessionAck == nil || !s.applyDeletionSessionAck ||
		s.deletionSessionCache == nil || !s.applyDeletionSessionCache || s.deletionAuditAck == nil || !s.applyDeletionAuditAck ||
		s.deletionOrganizationAck == nil || s.deletionAuthorizationAck == nil || s.deletionAuthorizationCache == nil ||
		s.deletionSCIM == nil || s.deletionSCIMAck == nil || s.deletionSCIMOrganizationAck == nil || s.deletionSSOOIDCAck == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.deletionSettlement = true
	return &selected, nil
}

// SettleProviderDeletion commits the owner terminal event and receipt only
// after all nine frozen proofs, current authority, holds and the original
// deadline are checked in one transaction. expectedVersion names the original
// pending aggregate version. Reconcile an unknown COMMIT with identical input;
// failed identifies only an exact attempt proved not to have committed.
func (s *ProviderService) SettleProviderDeletion(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	generation, expectedVersion uint64, failed identity.CommandID,
) (ProviderDeletionSettlementResult, error) {
	var out ProviderDeletionSettlementResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, expectedVersion, failed)
	if err != nil || generation != 1 || expectedVersion < 2 {
		return out, sso.ErrInvalidInput
	}
	if !s.deletionSettlement {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return out, err
	}
	store, err := sessionpg.NewRepository(s.pool, s.config.Session)
	if err != nil {
		return out, providerError(ctx, err)
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	p := &providerDeletionSessionAckPhase{service: s, store: store, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization,
			ProviderID: string(provider), CascadeID: parsed, Generation: generation}, settlementVersion: expectedVersion}
	out.Command, err = p.execute(ctx)
	if err != nil {
		if out.Command.Outcome == identity.CommitOutcomeUnknown {
			out.Cascade = organization.LifecycleCascadeResult{CascadeID: cascade, Generation: generation, Status: organization.CascadeUnknown}
		}
		return out, err
	}
	terminal, err := p.readCommittedProviderDeletionSettlement(ctx)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSettlementResult{}, err
	}
	out.Cascade = organization.LifecycleCascadeResult{CascadeID: cascade, Generation: generation, Status: organization.CascadeDeleted}
	out.TerminalEventID = terminal
	return out, nil
}

type providerDeletionSettlementOrigin struct {
	command      identity.CommandID
	event        string
	major, minor uint16
	version      uint64
	deadline     time.Time
	auditDigest  [32]byte
}

func (p *providerDeletionSessionAckPhase) providerDeletionSettlementArgs() []any {
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID,
		p.raw, strconv.FormatUint(p.scope.Generation, 10), strconv.FormatUint(p.settlementVersion, 10)}
}

func (p *providerDeletionSessionAckPhase) terminalReceiptArgs() []any {
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	return append(p.providerDeletionSettlementArgs(), command, strconv.FormatUint(p.settlementVersion+1, 10))
}

func (p *providerDeletionSessionAckPhase) readCommittedProviderDeletionSettlement(ctx context.Context) (string, error) {
	var event string
	if err := p.service.pool.Raw().QueryRow(ctx, selectProviderDeletionTerminalReceiptSQL, p.terminalReceiptArgs()...).Scan(&event); err != nil {
		return "", identity.UnavailableError{}
	}
	if !validProviderDeletionSettlementEvent(event) || p.settlementEvent != "" && p.settlementEvent != event {
		return "", identity.UnavailableError{}
	}
	return event, nil
}

func validProviderDeletionSettlementEvent(event string) bool {
	var raw [32]byte
	n, err := hex.Decode(raw[:], []byte(event))
	return err == nil && n == len(raw) && raw != ([32]byte{}) && hex.EncodeToString(raw[:]) == event
}

func (p *providerDeletionSessionAckPhase) applyProviderDeletionSettlement(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := requireProviderDeletionConsumerGuard(ctx, w, providerDeletionSettlementGuardSQL); err != nil {
		return zero, err
	}
	original, err := p.lockProviderDeletionSettlementOrigin(ctx, w)
	if err != nil {
		return zero, err
	}
	start, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	if !start.Before(original.deadline) {
		return zero, identity.ConflictError{}
	}
	applied, refs, err := p.lockProviderDeletionSettlementConsumers(ctx, w)
	if err != nil {
		return zero, err
	}
	if err := p.verifySettlementCanonicalReceipts(ctx, w, c, original, refs); err != nil {
		return zero, err
	}
	if err := p.verifySettlementSignedProofs(ctx, w, original, applied); err != nil {
		return zero, err
	}
	event, err := w.StageProviderDeletionSettlement(ctx, p, c, p.scope.CascadeID, p.scope.Generation)
	if err != nil {
		return zero, err
	}
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	affected, err := w.Exec(ctx, updateProviderDeletionTerminalReceiptSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		strconv.FormatUint(p.settlementVersion, 10), command, event)
	if err != nil {
		return zero, err
	}
	if affected != 1 {
		return zero, identity.ConflictError{}
	}
	p.settlementEvent = event
	transition := p.transition()
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) checkProviderDeletionSettlement(ctx context.Context, w kernel.Work) error {
	// Apply holds the provider, source, consumer and checkpoint rows until
	// commit. Recheck the written successor against the original deadline;
	// neither the request nor a later replay can renew it.
	args := append(p.terminalReceiptArgs(), p.settlementEvent)
	rows, err := w.Query(ctx, checkProviderDeletionTerminalReceiptSQL, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ConflictError{}
	}
	var event string
	if err := rows.Scan(&event); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil || event != p.settlementEvent {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) lockProviderDeletionSettlementOrigin(ctx context.Context, w kernel.Work) (providerDeletionSettlementOrigin, error) {
	var origin providerDeletionSettlementOrigin
	rows, err := w.Query(ctx, lockProviderDeletionSettlementOriginSQL, p.providerDeletionSettlementArgs()...)
	if err != nil {
		return origin, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return origin, err
		}
		return origin, identity.ConflictError{}
	}
	var wire []byte
	var command string
	var requested time.Time
	defer func() { clear(wire) }()
	if err := rows.Scan(&wire, &command, &origin.event, &requested, &origin.deadline); err != nil {
		return origin, err
	}
	origin.command, err = identity.ParseCommandID(command)
	if err != nil || !validProviderDeletionSettlementEvent(origin.event) || requested.IsZero() || !requested.Before(origin.deadline) ||
		rows.Next() || rows.Err() != nil {
		return origin, identity.UnavailableError{}
	}
	binding, err := decodeProviderDeletionAuditBinding(wire, p.binding.TenantID, sso.ProviderID(p.scope.ProviderID), origin.command)
	if err != nil {
		return origin, err
	}
	origin.major, origin.version = 1, p.settlementVersion
	origin.auditDigest, err = providerDeletionOriginalAuditDigest(binding, requested, origin.version)
	return origin, err
}

type providerDeletionSettlementReceiptRef struct {
	command identity.CommandID
	digest  [32]byte
}

func (p *providerDeletionSessionAckPhase) lockProviderDeletionSettlementConsumers(ctx context.Context, w kernel.Work) (
	map[string]identity.CommandID, map[string]providerDeletionSettlementReceiptRef, error,
) {
	rows, err := w.Query(ctx, lockProviderDeletionSettlementConsumersSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	applied := make(map[string]identity.CommandID, len(providerDeletionConsumers))
	refs := make(map[string]providerDeletionSettlementReceiptRef, 2)
	for rows.Next() {
		var owner string
		var version int64
		var fingerprint []byte
		var receipt storedProviderDeletionSessionApplication
		if err := rows.Scan(&owner, &version, &fingerprint, &receipt.state, &receipt.command, &receipt.at, &receipt.receipt, &receipt.digest); err != nil {
			return nil, nil, err
		}
		contract, exists := p.service.deletion.ConsumerContracts[owner]
		if !exists || applied[owner] != "" || version != int64(contract.Version) || len(fingerprint) != 32 || [32]byte(fingerprint) != contract.Fingerprint ||
			receipt.state != "applied" || receipt.at == nil || receipt.at.IsZero() || len(receipt.command) != 16 {
			return nil, nil, identity.ConflictError{}
		}
		id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(receipt.command))
		if err != nil {
			return nil, nil, identity.ConflictError{}
		}
		applied[owner] = id
		switch owner {
		case "identity/session", "audit":
			_, command, digest, _, ok := receipt.metadata()
			if !ok {
				return nil, nil, identity.ConflictError{}
			}
			refs[owner] = providerDeletionSettlementReceiptRef{command: command, digest: digest}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(applied) != len(providerDeletionConsumers) || len(refs) != 2 {
		return nil, nil, identity.ConflictError{}
	}
	return applied, refs, nil
}

func (p *providerDeletionSessionAckPhase) verifySettlementCanonicalReceipts(ctx context.Context, w kernel.Work, c identity.Command,
	original providerDeletionSettlementOrigin, refs map[string]providerDeletionSettlementReceiptRef,
) error {
	session, err := p.store.ObserveSSOProviderDeletionAcknowledgementInWork(ctx, w, p, c, p.scope, p.service.deletionSessionAck.Keys)
	if errors.Is(err, sessionpg.ErrRecordAbsent) {
		return identity.ConflictError{}
	}
	if err != nil {
		return err
	}
	if !p.matchesSettlementCanonicalReceipt(original, "identity/session", refs["identity/session"], session.CommandID, session.Acknowledgement) {
		return identity.ForbiddenError{}
	}
	owner, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return err
	}
	audit, err := owner.ObserveSSOProviderDeletionAcknowledgementInWork(ctx, w, p, c, p.auditScope(), p.service.deletionAuditAck.Keys)
	if errors.Is(err, auditpg.ErrSSOProviderDeletionAcknowledgementAbsent) {
		return identity.ConflictError{}
	}
	if err != nil {
		return err
	}
	if audit.OriginalCommandID != original.command || audit.BindingDigest != original.auditDigest ||
		!p.matchesSettlementCanonicalReceipt(original, "audit", refs["audit"], audit.CommandID, audit.Acknowledgement) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) matchesSettlementCanonicalReceipt(original providerDeletionSettlementOrigin, consumer string,
	ref providerDeletionSettlementReceiptRef, command identity.CommandID, proof identity.LifecycleAcknowledgementV1,
) bool {
	// Each owner has already verified the full signature and its protected
	// checkpoint semantics. Compare it to the immutable reference SSO applied.
	record := proof.Record()
	return proof.Valid() && ref.command == command && ref.digest == record.Digest && record.ConsumerID == consumer &&
		record.ContractVersion == p.service.deletion.ConsumerContracts[consumer].Version &&
		record.CascadeID == p.scope.CascadeID && record.Generation == p.scope.Generation &&
		record.EventProfile == identity.LifecycleEventKernelLifecycleSHA256V1 && record.EventID == original.event &&
		record.EventSchemaMajor == original.major && record.EventSchemaMinor == original.minor
}

const providerDeletionSettlementOriginSQL = ` FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.protocol='oidc' AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.aggregate_version=$6::numeric
 AND c.manifest_version='identity-lifecycle-consumers-v1'
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.trigger_schema_version=1`

const lockProviderDeletionSettlementOriginSQL = `SELECT e.binding,e.command_id,c.trigger_event_id,c.requested_at,c.deadline` +
	providerDeletionSettlementOriginSQL + ` AND c.state='pending' AND NOT c.legal_hold AND NOT p.deletion_legal_hold
 AND p.deletion_legal_hold_version>=c.legal_hold_version
 FOR NO KEY UPDATE OF c FOR SHARE OF p,e`

const lockProviderDeletionSettlementConsumersSQL = `SELECT consumer_id,contract_version,contract_fingerprint,state,applied_command_id,applied_at,
 COALESCE(session_ack_command_id,audit_ack_command_id),COALESCE(session_ack_digest,audit_ack_digest)
 FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric ORDER BY consumer_id LIMIT 10 FOR SHARE`

const updateProviderDeletionTerminalReceiptSQL = `WITH observed AS MATERIALIZED (SELECT clock_timestamp() AS at)
 UPDATE sso_providers.provider_deletion_cascades c
 SET state='deleted',terminal_command_id=$4,terminal_event_id=$5,terminal_version=aggregate_version+1,terminal_at=observed.at
 FROM observed WHERE cascade_id=$1 AND generation=$2::numeric AND aggregate_version=$3::numeric AND state='pending'
 AND NOT legal_hold AND observed.at>=requested_at AND observed.at<deadline`

const selectProviderDeletionTerminalReceiptSQL = `SELECT c.terminal_event_id` + providerDeletionSettlementOriginSQL +
	` AND c.state='deleted' AND c.terminal_command_id=$7 AND c.terminal_version=$8::numeric`

const checkProviderDeletionTerminalReceiptSQL = selectProviderDeletionTerminalReceiptSQL +
	` AND c.terminal_event_id=$9 AND NOT c.legal_hold AND NOT p.deletion_legal_hold
 AND p.deletion_legal_hold_version>=c.legal_hold_version AND clock_timestamp()<c.deadline`

const providerDeletionSettlementGuardSQL = providerDeletionSSOOIDCAcknowledgementGuardSQL + ` AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid='sso_providers.provider_deletion_cascades'::regclass
 AND conname='provider_deletion_cascades_terminal_check' AND convalidated)
 AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='sso_providers.provider_deletion_cascades'::regclass
 AND t.tgname='provider_deletion_cascades_settlement_guard' AND t.tgenabled IN ('O','A')
 AND NOT t.tgisinternal AND t.tgtype=31 AND NOT t.tgdeferrable AND NOT t.tginitdeferred
 AND t.tgfoid='sso_providers.keep_provider_deletion_settlement()'::regprocedure)
 AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='sso_providers.provider_deletion_cascades'::regclass
 AND t.tgname='provider_deletion_cascades_no_truncate' AND t.tgenabled IN ('O','A')
 AND NOT t.tgisinternal AND t.tgtype=34 AND NOT t.tgdeferrable AND NOT t.tginitdeferred
 AND t.tgfoid='sso_providers.keep_provider_deletion_settlement()'::regprocedure)`
