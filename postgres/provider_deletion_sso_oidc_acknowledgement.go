package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

const providerDeletionSSOConsumerID = "sso"

// ProviderDeletionSSOAcknowledgementConfig selects the SSO owner's current
// signing key and retained verification keys. Keep keys while proofs may replay.
type ProviderDeletionSSOAcknowledgementConfig struct {
	CurrentKeyVersion uint32
	Keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format redacts the signing configuration.
func (ProviderDeletionSSOAcknowledgementConfig) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.postgres.ProviderDeletionSSOAcknowledgementConfig(redacted)"))
}

// MarshalJSON refuses to serialize the signing configuration.
func (ProviderDeletionSSOAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionSSOAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// WithProviderDeletionSSOOIDCAcknowledgement selects only the never-enabled
// OIDC SSO acknowledgement writer. Install both migration phases first. The
// returned service owns a copy of the key map; the receiver is unchanged.
func (s *ProviderService) WithProviderDeletionSSOOIDCAcknowledgement(c ProviderDeletionSSOAcknowledgementConfig) (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletion == nil || !ProviderDeletionSCIMAcknowledgementConfig(c).valid() {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	c.Keys = maps.Clone(c.Keys)
	selected.deletionSSOOIDCAck = &c
	return &selected, nil
}

// ProviderDeletionSSOOIDCAcknowledgementResult reports the native operation
// and, only after verified commit, its exact retained SSO proof.
type ProviderDeletionSSOOIDCAcknowledgementResult struct {
	Command         identity.CommandResult
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// ApplyProviderDeletionSSOOIDCAcknowledgement closes only the SSO consumer for
// a deleted, never-enabled static OIDC provider. It requires the original actor
// and the retained committed first-credential retirement at that exact scope.
// Retry an unknown COMMIT with identical arguments; failed names only an exact
// attempt proved not to have committed. Other consumers and aggregate deletion
// stay under their respective owners.
func (s *ProviderService) ApplyProviderDeletionSSOOIDCAcknowledgement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, rotation, retirement, failed identity.CommandID,
) (ProviderDeletionSSOOIDCAcknowledgementResult, error) {
	var out ProviderDeletionSSOOIDCAcknowledgementResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, failed)
	if err != nil {
		return out, err
	}
	if s.deletionSSOOIDCAck == nil {
		return out, sso.ErrForbidden
	}
	for _, id := range []identity.CommandID{rotation, retirement} {
		if _, err := identity.ParseCommandID(string(id)); err != nil || id == failed {
			return out, sso.ErrInvalidInput
		}
	}
	if rotation == retirement {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return out, err
	}
	var guarded bool
	if err := s.pool.Raw().QueryRow(ctx, providerDeletionSSOOIDCAcknowledgementGuardSQL).Scan(&guarded); err != nil || !guarded {
		return out, sso.ErrUnavailable
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	p := &providerDeletionSessionAckPhase{service: s, admission: admission, raw: raw, failed: failed,
		scope:          sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: parsed, Generation: generation},
		oidcCredential: &providerDeletionOIDCCredentialWork{rotation: rotation, retirement: retirement}}
	if err := s.pool.Raw().QueryRow(ctx, `SELECT c.trigger_event_id`+providerDeletionSSOOIDCProofScopeSQL, p.ssoOIDCAcknowledgementArgs()...).Scan(&p.oidcCredential.event); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, sso.ErrForbidden
		}
		return out, providerError(ctx, err)
	}
	if err := p.authenticateOIDCCredentialRetirement(ctx); err != nil {
		return out, providerError(ctx, err)
	}
	out.Command, err = p.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSSOOIDCAcknowledgementResult{}, err
	}
	stored, err := scanSSOOIDCAcknowledgement(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSSOOIDCAcknowledgementSQL, p.ssoOIDCAcknowledgementArgs()...))
	defer clear(stored.wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	ack, err := p.verifySSOOIDCAcknowledgement(stored)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSSOOIDCAcknowledgementResult{}, err
	}
	out.Acknowledgement = ack
	return out, nil
}

// Never-enabled version provenance excludes login, logout (including its
// encrypted request preparation), SSO runtime directory sync and token custody:
// their native admission and final Work checks require an enabled provider.
// This does not infer that an independently owned SCIM connection is absent.
const providerDeletionSSOOIDCProofScopeSQL = providerOIDCCredentialDeletionScopeSQL + `
 AND u.state IN ('pending','applied')
 AND EXISTS (SELECT 1 FROM identity.commands j WHERE j.command_id=$11 AND j.tenant_id=p.tenant_id
 AND j.purpose='identity.sso.provider-deletion.retire-oidc-credential' AND j.state='committed')
 AND NOT EXISTS (SELECT 1 FROM sso_providers.credentials k WHERE
 (k.tenant_id,k.organization_id,k.provider_id)=(p.tenant_id,p.organization_id,p.provider_id))`

const selectProviderDeletionSSOOIDCAcknowledgementSQL = `SELECT c.trigger_event_id,u.state,u.applied_command_id,u.applied_at,
 u.sso_ack_key_version,u.sso_acknowledgement,u.sso_ack_retirement_command_id` + providerDeletionSSOOIDCProofScopeSQL

const lockProviderDeletionSSOOIDCAcknowledgementSQL = selectProviderDeletionSSOOIDCAcknowledgementSQL + ` FOR UPDATE OF p,u FOR SHARE OF c,e`

const updateProviderDeletionSSOOIDCAcknowledgementSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$5,applied_at=$6,sso_ack_key_version=$7,sso_acknowledgement=$8,sso_ack_retirement_command_id=$9
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='sso' AND state='pending'
 AND contract_version=$3 AND contract_fingerprint=$4`

const providerDeletionSSOOIDCAcknowledgementGuardSQL = providerDeletionSCIMOrganizationGuardSQL + ` AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey)
 WHERE c.conrelid='sso_providers.provider_deletion_consumers'::regclass
 AND c.conname='provider_deletion_consumers_authorization_application_check' AND c.convalidated
 AND a.attname='sso_ack_retirement_command_id' AND NOT a.attisdropped)`

func (p *providerDeletionSessionAckPhase) ssoOIDCAcknowledgementArgs() []any {
	retirement, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.oidcCredential.retirement))
	return append(p.oidcCredentialScopeArgs(), retirement)
}

// Use the original registered owner, not the caller's command ID or mere row
// absence, to authenticate the retained request and terminal result. This
// lookup cannot restart a pending retirement or disclose its sealed input.
func (p *providerDeletionSessionAckPhase) authenticateOIDCCredentialRetirement(ctx context.Context) error {
	prior := &providerDeletionSessionAckPhase{service: p.service, admission: p.admission, raw: p.raw, scope: p.scope,
		oidcCredential: &providerDeletionOIDCCredentialWork{rotation: p.oidcCredential.rotation, event: p.oidcCredential.event}}
	s := p.service
	actor, err := p.admission.session.Session.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{prior})
	if err != nil {
		return err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	if err != nil {
		return err
	}
	op := prior.operation()
	binding := prior.commandBinding(prior.requestScope(actor.UserID), p.oidcCredential.retirement)
	caller := s.kernelDecisionFor(actor.UserID, "identity.user", string(actor.UserID), op.OperationID)
	query := providerRecovery(binding)
	prepared, wire, err := coordinator.QueryRequestPreparation(ctx, query, caller, prior.registration(), prior)
	defer clear(wire)
	if err != nil {
		return err
	}
	if _, err := prior.openRequest(ctx, prepared, wire); err != nil || prior.commandBinding(prepared.Scope, prepared.Admission.CommandID) != binding {
		return identity.ForbiddenError{}
	}
	record, err := coordinator.QueryCommand(ctx, query, caller)
	if err != nil {
		return err
	}
	if record.Validate() != nil || record.Binding != binding || record.Outcome != identity.CommitOutcomeCommitted || record.Feature == nil || *record.Feature != op {
		return identity.ForbiddenError{}
	}
	return nil
}

type storedSSOOIDCAcknowledgement struct {
	storedProviderDeletionSCIMConsumer
	retirement []byte
}

func scanSSOOIDCAcknowledgement(row interface{ Scan(...any) error }) (storedSSOOIDCAcknowledgement, error) {
	var stored storedSSOOIDCAcknowledgement
	err := row.Scan(&stored.event, &stored.state, &stored.command, &stored.at, &stored.keyVersion, &stored.wire, &stored.retirement)
	return stored, err
}

func (p *providerDeletionSessionAckPhase) lockSSOOIDCAcknowledgement(ctx context.Context, w kernel.Work) (storedSSOOIDCAcknowledgement, error) {
	rows, err := w.Query(ctx, lockProviderDeletionSSOOIDCAcknowledgementSQL, p.ssoOIDCAcknowledgementArgs()...)
	if err != nil {
		return storedSSOOIDCAcknowledgement{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return storedSSOOIDCAcknowledgement{}, err
		}
		return storedSSOOIDCAcknowledgement{}, identity.ForbiddenError{}
	}
	stored, err := scanSSOOIDCAcknowledgement(rows)
	if err != nil || rows.Next() || rows.Err() != nil || stored.event != p.oidcCredential.event {
		clear(stored.wire)
		return storedSSOOIDCAcknowledgement{}, identity.UnavailableError{}
	}
	rows.Close()
	if err := requireProviderDeletionConsumerGuard(ctx, w, providerDeletionSSOOIDCAcknowledgementGuardSQL); err != nil {
		clear(stored.wire)
		return storedSSOOIDCAcknowledgement{}, err
	}
	return stored, nil
}

func (p *providerDeletionSessionAckPhase) ssoOIDCAcknowledgementSpec(at time.Time) identity.LifecycleAcknowledgementSpecV1 {
	version := p.transition().AfterVersion
	return identity.LifecycleAcknowledgementSpecV1{CascadeID: p.scope.CascadeID, Generation: p.scope.Generation,
		ConsumerID: providerDeletionSSOConsumerID, ContractVersion: p.service.deletion.ConsumerContracts[providerDeletionSSOConsumerID].Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: p.oidcCredential.event, EventSchemaMajor: 1,
		CheckpointVersion: version, MutationVersion: version, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}
}

func (p *providerDeletionSessionAckPhase) verifySSOOIDCAcknowledgement(stored storedSSOOIDCAcknowledgement) (identity.LifecycleAcknowledgementV1, error) {
	retirement, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.oidcCredential.retirement))
	if stored.at == nil || !bytes.Equal(stored.retirement, retirement) {
		return identity.LifecycleAcknowledgementV1{}, identity.UnavailableError{}
	}
	return verifySignedProviderDeletionConsumerProof(stored.storedProviderDeletionSCIMConsumer,
		p.ssoOIDCAcknowledgementSpec(*stored.at), p.binding.CommandID, p.service.deletionSSOOIDCAck.Keys)
}

func (p *providerDeletionSessionAckPhase) applySSOOIDCAcknowledgement(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	stored, err := p.lockSSOOIDCAcknowledgement(ctx, w)
	defer clear(stored.wire)
	if err != nil {
		return zero, err
	}
	if stored.state != "pending" || stored.command != nil || stored.at != nil || stored.keyVersion != nil || stored.wire != nil || stored.retirement != nil {
		return zero, identity.ConflictError{}
	}
	keys := p.service.deletionSSOOIDCAck
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(p.ssoOIDCAcknowledgementSpec(now), keys.Keys[keys.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != keys.CurrentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	selected := p.service.deletion.ConsumerContracts[providerDeletionSSOConsumerID]
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	retirement, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.oidcCredential.retirement))
	n, err := w.Exec(ctx, updateProviderDeletionSSOOIDCAcknowledgementSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(selected.Version), selected.Fingerprint[:], command, now, int64(keys.CurrentKeyVersion), wire, retirement)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: p.transition().AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) checkSSOOIDCAcknowledgement(ctx context.Context, w kernel.Work) error {
	stored, err := p.lockSSOOIDCAcknowledgement(ctx, w)
	defer clear(stored.wire)
	if err != nil {
		return err
	}
	_, err = p.verifySSOOIDCAcknowledgement(stored)
	return err
}
