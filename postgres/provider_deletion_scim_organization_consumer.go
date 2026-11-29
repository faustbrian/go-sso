package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

const providerDeletionSCIMOrganizationConsumerID = "scim/organization"

// WithProviderDeletionSCIMOrganizationConsumerApplication selects an independent
// signer for the directory consumer. Install both phases of the SCIM organization
// consumer migration and the organization directory inventory guards and indexes.
// Keep retired verification keys while original acknowledgements can be replayed.
func (s *ProviderService) WithProviderDeletionSCIMOrganizationConsumerApplication(c ProviderDeletionSCIMAcknowledgementConfig) (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletion == nil || s.config.Organizations == nil || !c.valid() {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	c.Keys = maps.Clone(c.Keys)
	selected.deletionSCIMOrganizationAck = &c
	return &selected, nil
}

// ProviderDeletionSCIMOrganizationConsumerApplicationResult carries the native
// command outcome and, only on verified commit, the original directory proof.
type ProviderDeletionSCIMOrganizationConsumerApplicationResult struct {
	Command         identity.CommandResult
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// ApplyProviderDeletionSCIMOrganizationAcknowledgement closes only the provider's
// directory consumer. Both active-grant tails must be empty under the guarded
// organization writer lock in the original transaction. It does not retire any
// grants, close the SCIM core consumer, or finalize the provider. Retry unknown
// outcomes with exactly the original arguments. Failed identifies an otherwise
// matching command that was proved not to have committed.
func (s *ProviderService) ApplyProviderDeletionSCIMOrganizationAcknowledgement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionSCIMOrganizationConsumerApplicationResult, error) {
	var out ProviderDeletionSCIMOrganizationConsumerApplicationResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, failed)
	if err != nil {
		return out, err
	}
	if s.deletionSCIMOrganizationAck == nil {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return out, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	p := &providerDeletionSessionAckPhase{service: s, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: parsed, Generation: generation}}
	stored, err := readProviderDeletionSCIMOrganizationConsumer(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSCIMOrganizationConsumerSQL, p.scimMembershipSourceArgs()...))
	defer clear(stored.wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, sso.ErrForbidden
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	var guarded bool
	if err := s.pool.Raw().QueryRow(ctx, providerDeletionSCIMOrganizationGuardSQL).Scan(&guarded); err != nil || !guarded {
		return out, sso.ErrUnavailable
	}
	scope := organizationpg.SSOProviderDirectoryInventoryScope{TenantID: s.authentication.TenantID, OrganizationID: organization.ID(s.updateOrganization),
		ProviderID: organization.ID(provider), CascadeID: parsed, SourceGeneration: stored.sourceVersion, MappingVersion: stored.mappingVersion}
	fields, err := scope.ExhaustionFields(generation)
	if err != nil {
		return out, providerError(ctx, err)
	}
	fields = append(fields, identity.FeatureField{Name: "provider.scim-organization-trigger-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: stored.event}})
	p.scimOrganization = &providerDeletionSCIMOrganizationWork{scope: scope, fields: fields, event: stored.event}
	out.Command, err = p.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSCIMOrganizationConsumerApplicationResult{}, err
	}
	applied, err := readProviderDeletionSCIMOrganizationConsumer(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSCIMOrganizationConsumerSQL, p.scimMembershipSourceArgs()...))
	defer clear(applied.wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	ack, err := p.verifySCIMOrganizationApplication(applied)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSCIMOrganizationConsumerApplicationResult{}, err
	}
	out.Acknowledgement = ack
	return out, nil
}

type providerDeletionSCIMOrganizationWork struct {
	scope  organizationpg.SSOProviderDirectoryInventoryScope
	fields []identity.FeatureField
	event  string
}

type storedProviderDeletionSCIMOrganizationConsumer struct {
	storedProviderDeletionSCIMConsumer
	mappingVersion uint64
}

const selectProviderDeletionSCIMOrganizationConsumerSQL = `SELECT c.aggregate_version::text,COALESCE(p.metadata_mapping_version,p.mapping_version)::text,
 c.trigger_event_id,u.state,u.applied_command_id,u.applied_at,u.scim_ack_key_version,u.scim_acknowledgement` + providerDeletionSCIMMembershipScopeSQL

const lockProviderDeletionSCIMOrganizationConsumerSQL = selectProviderDeletionSCIMOrganizationConsumerSQL + ` FOR UPDATE OF u FOR SHARE OF p,c,e`
const recoverProviderDeletionSCIMOrganizationConsumerSQL = selectProviderDeletionSCIMOrganizationConsumerSQL + ` FOR SHARE OF p,c,e,u`

const updateProviderDeletionSCIMOrganizationConsumerSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$5,applied_at=$6,scim_ack_key_version=$7,scim_acknowledgement=$8
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='scim/organization' AND state='pending'
 AND contract_version=$3 AND contract_fingerprint=$4`

// The old validated CHECK has the same name and the same columns. Its
// definition lacks the distinct consumer literal until phase two commits.
const providerDeletionSCIMOrganizationGuardSQL = providerDeletionSCIMProofGuardSQL + `
 AND pg_catalog.current_setting('session_replication_role')='origin'
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='sso_providers.provider_deletion_consumers'::regclass
 AND c.conname='provider_deletion_consumers_authorization_application_check' AND c.convalidated
 AND pg_catalog.strpos(pg_catalog.pg_get_constraintdef(c.oid),pg_catalog.quote_literal('scim/organization'))>0)`

func readProviderDeletionSCIMOrganizationConsumer(row interface{ Scan(...any) error }) (storedProviderDeletionSCIMOrganizationConsumer, error) {
	var stored storedProviderDeletionSCIMOrganizationConsumer
	var source, mapping string
	err := row.Scan(&source, &mapping, &stored.event, &stored.state, &stored.command, &stored.at, &stored.keyVersion, &stored.wire)
	if err == nil {
		var p providerDeletionOrganizationSource
		p, err = parseProviderDeletionOrganizationSource(source, mapping)
		stored.sourceVersion, stored.mappingVersion = p.generation, p.mappingVersion
	}
	return stored, err
}

func (p *providerDeletionSessionAckPhase) directoryConsumerSpec(at time.Time) identity.LifecycleAcknowledgementSpecV1 {
	version := p.transition().AfterVersion
	return identity.LifecycleAcknowledgementSpecV1{CascadeID: p.scope.CascadeID, Generation: p.scope.Generation,
		ConsumerID: providerDeletionSCIMOrganizationConsumerID, ContractVersion: p.service.deletion.ConsumerContracts[providerDeletionSCIMOrganizationConsumerID].Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: p.scimOrganization.event, EventSchemaMajor: 1,
		CheckpointVersion: version, MutationVersion: version, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}
}

func (p *providerDeletionSessionAckPhase) verifySCIMOrganizationApplication(stored storedProviderDeletionSCIMOrganizationConsumer) (identity.LifecycleAcknowledgementV1, error) {
	if !p.scimOrganization.matches(stored) || stored.at == nil {
		return identity.LifecycleAcknowledgementV1{}, identity.UnavailableError{}
	}
	return verifyProviderDeletionSCIMOrganizationProof(stored.storedProviderDeletionSCIMConsumer,
		p.directoryConsumerSpec(*stored.at), p.binding.CommandID, p.service.deletionSCIMOrganizationAck.Keys)
}

func (e *providerDeletionSCIMOrganizationWork) matches(stored storedProviderDeletionSCIMOrganizationConsumer) bool {
	return stored.sourceVersion == e.scope.SourceGeneration && stored.mappingVersion == e.scope.MappingVersion && stored.event == e.event
}

func (stored storedProviderDeletionSCIMOrganizationConsumer) pending() bool {
	return stored.state == "pending" && stored.command == nil && stored.at == nil && stored.keyVersion == nil && stored.wire == nil
}

func (p *providerDeletionSessionAckPhase) lockSCIMOrganizationWork(ctx context.Context, w kernel.Work, c identity.Command) (storedProviderDeletionSCIMOrganizationConsumer, error) {
	if err := requireProviderAdminSessionIdentity(ctx, w, p, c, p.service.config, p.admission, p.binding); err != nil {
		return storedProviderDeletionSCIMOrganizationConsumer{}, err
	}
	// The organization lock must precede the retained SSO provider and consumer
	// locks; older directory writers synchronize their commit with this lock.
	if err := p.service.config.Organizations.RequireSSOProviderDirectoryInventoryExhausted(ctx, w, p, c, p.scimOrganization.scope, p.scope.Generation, p.admission.organization); err != nil {
		return storedProviderDeletionSCIMOrganizationConsumer{}, err
	}
	if err := requireSCIMOrganizationGuard(ctx, w); err != nil {
		return storedProviderDeletionSCIMOrganizationConsumer{}, err
	}
	stored, err := readSCIMOrganizationWorkRow(w.Query(ctx, lockProviderDeletionSCIMOrganizationConsumerSQL, p.scimMembershipSourceArgs()...))
	if err == nil && !p.scimOrganization.matches(stored) {
		err = identity.ForbiddenError{}
	}
	if err == nil {
		err = requireProviderAdminSessionDeadline(ctx, w, p.admission, true)
	}
	return stored, err
}

func (p *providerDeletionSessionAckPhase) applySCIMOrganization(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	stored, err := p.lockSCIMOrganizationWork(ctx, w, c)
	defer clear(stored.wire)
	if err != nil {
		return zero, err
	}
	if !stored.pending() {
		return zero, identity.ConflictError{}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(raw) != 16 {
		return zero, identity.UnavailableError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	keys := p.service.deletionSCIMOrganizationAck
	ack, err := identity.SealLifecycleAcknowledgementV1(p.directoryConsumerSpec(now), keys.Keys[keys.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != keys.CurrentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	selected := p.service.deletion.ConsumerContracts[providerDeletionSCIMOrganizationConsumerID]
	n, err := w.Exec(ctx, updateProviderDeletionSCIMOrganizationConsumerSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(selected.Version), selected.Fingerprint[:], raw, now, int64(keys.CurrentKeyVersion), wire)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	transition := p.transition()
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) checkSCIMOrganizationApplication(ctx context.Context, w kernel.Work, c identity.Command) error {
	stored, err := p.lockSCIMOrganizationWork(ctx, w, c)
	defer clear(stored.wire)
	if err != nil {
		return err
	}
	_, err = p.verifySCIMOrganizationApplication(stored)
	return err
}

func (p *providerDeletionSessionAckPhase) recoverSCIMOrganizationApplication(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if err := requireSCIMOrganizationGuard(ctx, w); err != nil {
		return kernel.RecoveryUnknown, err
	}
	stored, err := readSCIMOrganizationWorkRow(w.Query(ctx, recoverProviderDeletionSCIMOrganizationConsumerSQL, p.scimMembershipSourceArgs()...))
	defer clear(stored.wire)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !p.scimOrganization.matches(stored) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if stored.pending() {
		return kernel.RecoveryNotCommitted, nil
	}
	if _, err := p.verifySCIMOrganizationApplication(stored); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}

func requireSCIMOrganizationGuard(ctx context.Context, w providerDeletionAuthorizationQuery) error {
	return requireProviderDeletionConsumerGuard(ctx, w, providerDeletionSCIMOrganizationGuardSQL)
}

func requireProviderDeletionConsumerGuard(ctx context.Context, w providerDeletionAuthorizationQuery, query string) error {
	rows, err := w.Query(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	var guarded bool
	if !rows.Next() || rows.Scan(&guarded) != nil || rows.Next() || rows.Err() != nil || !guarded {
		return identity.UnavailableError{}
	}
	return nil
}

func readSCIMOrganizationWorkRow(rows *kernel.WorkRows, err error) (storedProviderDeletionSCIMOrganizationConsumer, error) {
	if err != nil {
		return storedProviderDeletionSCIMOrganizationConsumer{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return storedProviderDeletionSCIMOrganizationConsumer{}, err
		}
		return storedProviderDeletionSCIMOrganizationConsumer{}, identity.ForbiddenError{}
	}
	stored, err := readProviderDeletionSCIMOrganizationConsumer(rows)
	if err == nil && (rows.Next() || rows.Err() != nil) {
		err = identity.UnavailableError{}
	}
	return stored, err
}
