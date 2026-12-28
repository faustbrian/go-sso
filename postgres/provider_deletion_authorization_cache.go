package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

const providerDeletionAuthorizationCacheConsumerID = "authorization/valkey"

// ProviderDeletionAuthorizationCacheAcknowledgementConfig selects the signer
// and retained verification keys for the authorization cache consumer.
type ProviderDeletionAuthorizationCacheAcknowledgementConfig struct {
	CurrentKeyVersion uint32
	Keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format redacts signing configuration.
func (ProviderDeletionAuthorizationCacheAcknowledgementConfig) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.postgres.ProviderDeletionAuthorizationCacheAcknowledgementConfig(redacted)"))
}

// MarshalJSON refuses to serialize signing configuration.
func (ProviderDeletionAuthorizationCacheAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionAuthorizationCacheAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// WithProviderDeletionAuthorizationCacheApplication selects the authorization
// cache consumer, using only the role projection configured on Organizations.
// Select the native authorization verifier and install both cache migration
// phases first. The returned service copies its signing keys.
func (s *ProviderService) WithProviderDeletionAuthorizationCacheApplication(c ProviderDeletionAuthorizationCacheAcknowledgementConfig) (*ProviderService, error) {
	if s == nil || s.deletion == nil || s.deletionAuthorizationAck == nil || s.config.Organizations == nil || !ProviderDeletionSCIMAcknowledgementConfig(c).valid() {
		return nil, sso.ErrInvalidInput
	}
	// Deletion already binds organization authority to its own primary. Only
	// copy the configured reader's projection; never its repository/pool.
	primary, err := s.config.Organizations.WithProviderRoleProjectionFrom(s.configuredOrganizations)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	if _, err := primary.ProviderRoleProjectionDigest(s.authentication.TenantID, organization.ID(s.updateOrganization)); err != nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.config.Organizations = primary
	c.Keys = maps.Clone(c.Keys)
	selected.deletionAuthorizationCache = &c
	return &selected, nil
}

// ProviderDeletionAuthorizationCacheApplicationResult contains the native
// command and, on verified commit only, its retained cache acknowledgement.
type ProviderDeletionAuthorizationCacheApplicationResult struct {
	Command         identity.CommandResult
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// ApplyProviderDeletionAuthorizationCacheAcknowledgement requires the exact
// original signed native authorization proof. It confirms a monotonic advance
// on the selected projection outside Work, then fences the original owner
// epoch and applies only authorization/valkey in native Work. An unconfirmed
// advance returns no acknowledgement, even if that advance took effect. An
// unknown COMMIT must be retried with the same inputs and projection identity;
// failed selects only a native command proved not to have committed.
func (s *ProviderService) ApplyProviderDeletionAuthorizationCacheAcknowledgement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionAuthorizationCacheApplicationResult, error) {
	var out ProviderDeletionAuthorizationCacheApplicationResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, failed)
	if err != nil {
		return out, err
	}
	if s.deletionAuthorizationCache == nil {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := s.openProviderDeletionOrganization(ctx, provider, parsed, generation, 0, failed)
	if err != nil {
		return out, err
	}
	var guarded bool
	if err := s.pool.Raw().QueryRow(ctx, providerDeletionAuthorizationCacheGuardSQL).Scan(&guarded); err != nil || !guarded {
		return out, sso.ErrUnavailable
	}
	source, err := p.readAuthorizationCacheSource(ctx)
	if err != nil {
		return out, providerError(ctx, err)
	}
	tenant, org := s.authentication.TenantID, organization.ID(s.updateOrganization)
	projection, err := s.config.Organizations.ProviderRoleProjectionDigest(tenant, org)
	if err != nil {
		return out, providerError(ctx, err)
	}
	p.authorizationCache = &providerDeletionAuthorizationCacheEvidence{source: source, projection: projection}
	stored, err := scanAuthorizationCacheConsumer(s.pool.Raw().QueryRow(ctx, selectProviderDeletionAuthorizationCacheSQL, p.authorizationCacheArgs()...))
	defer clear(stored.wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, sso.ErrForbidden
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	if stored.event != source.event {
		return out, sso.ErrForbidden
	}
	if stored.pending() {
		if _, err := s.admitDelete(ctx); err != nil {
			return out, err
		}
		p.authorizationCache.observed, err = s.config.Organizations.AdvanceProviderRoleProjection(ctx, tenant, org)
		if err != nil {
			return out, providerError(ctx, err)
		}
	} else if !p.authorizationCache.matches(stored) {
		return out, sso.ErrForbidden
	}
	out.Command, err = p.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionAuthorizationCacheApplicationResult{}, err
	}
	applied, err := scanAuthorizationCacheConsumer(s.pool.Raw().QueryRow(ctx, selectProviderDeletionAuthorizationCacheSQL, p.authorizationCacheArgs()...))
	defer clear(applied.wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	ack, err := p.verifyAuthorizationCacheAcknowledgement(applied)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionAuthorizationCacheApplicationResult{}, err
	}
	out.Acknowledgement = ack
	return out, nil
}

type providerDeletionAuthorizationCacheSource struct {
	event   string
	command identity.CommandID
	digest  [32]byte
}

type providerDeletionAuthorizationCacheEvidence struct {
	source     providerDeletionAuthorizationCacheSource
	projection [32]byte
	observed   organization.CredentialAuthorityObservation
}

func (e *providerDeletionAuthorizationCacheEvidence) identity() string {
	return hex.EncodeToString(e.projection[:]) + "\x00" + string(e.source.command) + "\x00" + hex.EncodeToString(e.source.digest[:])
}

func (p *providerDeletionSessionAckPhase) authorizationCacheFields() []identity.FeatureField {
	e := p.authorizationCache
	fields := append(p.scope.Fields(),
		identity.FeatureField{Name: "provider.authorization-cache-projection", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: e.projection[:]}},
		identity.FeatureField{Name: "provider.authorization-cache-source-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: e.source.digest[:]}},
		identity.FeatureField{Name: "provider.authorization-cache-source-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(e.source.command)}})
	if p.failed != "" {
		fields = append(fields, identity.FeatureField{Name: "provider.failed-authorization-cache-ack-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.failed)}})
	}
	return fields
}

func (p *providerDeletionSessionAckPhase) readAuthorizationCacheSource(ctx context.Context) (providerDeletionAuthorizationCacheSource, error) {
	var zero providerDeletionAuthorizationCacheSource
	service := p.service
	receipt, found, err := service.config.Organizations.ObserveSSOProviderRoleRetirementTerminalReceipt(ctx, p.orgRoles.scope)
	if err != nil {
		return zero, err
	}
	if !found {
		return zero, identity.ConflictError{}
	}
	scope := receipt.Scope
	scope.ExpectedRevision = 0
	if scope != p.orgRoles.scope || receipt.Result.Revision == 0 || receipt.Scope.ExpectedRevision != receipt.Result.Revision-1 || !receipt.Result.Exhausted || receipt.Result.Retired >= 64 {
		return zero, identity.UnavailableError{}
	}
	var source storedProviderDeletionAuthorizationConsumer
	err = source.scan(service.pool.Raw().QueryRow(ctx, selectProviderDeletionAuthorizationConsumerApplicationSQL, p.authorizationApplicationArgs()...))
	defer clear(source.wire)
	if err != nil {
		return zero, err
	}
	if source.pending() {
		return zero, identity.ConflictError{}
	}
	p.authorizationApplication = &providerDeletionAuthorizationApplicationEvidence{receipt: receipt, event: source.event}
	return p.verifyAuthorizationCacheSource(source)
}

func (p *providerDeletionSessionAckPhase) verifyAuthorizationCacheSource(stored storedProviderDeletionAuthorizationConsumer) (providerDeletionAuthorizationCacheSource, error) {
	var zero providerDeletionAuthorizationCacheSource
	source := *p
	source.binding.CommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(stored.command))
	ack, err := source.verifyAuthorizationApplication(stored)
	if err != nil {
		return zero, err
	}
	return providerDeletionAuthorizationCacheSource{event: stored.event, command: source.binding.CommandID, digest: ack.Record().Digest}, nil
}

const selectProviderDeletionAuthorizationCacheSQL = `SELECT c.trigger_event_id,u.state,u.applied_command_id,u.applied_at,
 u.authorization_cache_ack_key_version,u.authorization_cache_acknowledgement,u.authorization_cache_projection_digest,
 u.authorization_cache_source_command_id,u.authorization_cache_epoch::text` + providerDeletionOriginalSourceSQL + `
 AND u.consumer_id='authorization/valkey' AND u.state IN ('pending','applied')
 AND u.contract_version=$7 AND u.contract_fingerprint=$8`

const lockProviderDeletionAuthorizationCacheSQL = selectProviderDeletionAuthorizationCacheSQL + ` FOR UPDATE OF u FOR SHARE OF p,c,e`

const updateProviderDeletionAuthorizationCacheSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$5,applied_at=$6,authorization_cache_ack_key_version=$7,authorization_cache_acknowledgement=$8,
 authorization_cache_projection_digest=$9,authorization_cache_source_command_id=$10,authorization_cache_epoch=$11::numeric
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='authorization/valkey' AND state='pending'
 AND contract_version=$3 AND contract_fingerprint=$4`

const providerDeletionAuthorizationCacheGuardSQL = providerDeletionSSOOIDCAcknowledgementGuardSQL + ` AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey)
 WHERE c.conrelid='sso_providers.provider_deletion_consumers'::regclass
 AND c.conname='provider_deletion_consumers_authorization_application_check' AND c.convalidated
 AND a.attname='authorization_cache_epoch' AND NOT a.attisdropped)`

func (p *providerDeletionSessionAckPhase) authorizationCacheArgs() []any {
	selected := p.service.deletion.ConsumerContracts[providerDeletionAuthorizationCacheConsumerID]
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested, int64(selected.Version), selected.Fingerprint[:]}
}

type storedAuthorizationCacheConsumer struct {
	storedProviderDeletionSCIMConsumer
	projection []byte
	source     []byte
	epoch      uint64
}

func scanAuthorizationCacheConsumer(row interface{ Scan(...any) error }) (storedAuthorizationCacheConsumer, error) {
	var stored storedAuthorizationCacheConsumer
	var epoch *string
	err := row.Scan(&stored.event, &stored.state, &stored.command, &stored.at, &stored.keyVersion, &stored.wire, &stored.projection, &stored.source, &epoch)
	if err == nil && epoch != nil {
		stored.epoch, err = strconv.ParseUint(*epoch, 10, 64)
		if err != nil || stored.epoch == 0 {
			err = identity.UnavailableError{}
		}
	}
	return stored, err
}

func (stored storedAuthorizationCacheConsumer) pending() bool {
	return stored.state == "pending" && stored.command == nil && stored.at == nil && stored.keyVersion == nil && stored.wire == nil && stored.projection == nil && stored.source == nil && stored.epoch == 0
}

func (e *providerDeletionAuthorizationCacheEvidence) matches(stored storedAuthorizationCacheConsumer) bool {
	return stored.state == "applied" && stored.event == e.source.event && bytes.Equal(stored.projection, e.projection[:]) &&
		base64.RawURLEncoding.EncodeToString(stored.source) == string(e.source.command) && stored.epoch > 0
}

func (p *providerDeletionSessionAckPhase) lockAuthorizationCache(ctx context.Context, w kernel.Work) (storedAuthorizationCacheConsumer, error) {
	var zero storedAuthorizationCacheConsumer
	e := p.authorizationCache
	organizations := p.service.config.Organizations
	projection, err := organizations.ProviderRoleProjectionDigest(p.binding.TenantID, organization.ID(p.scope.OrganizationID))
	if err != nil || projection != e.projection {
		return zero, identity.UnavailableError{}
	}
	if err := organizations.RequireCredentialAuthority(ctx, w, p, e.observed); err != nil {
		return zero, err
	}
	if err := requireProviderDeletionConsumerGuard(ctx, w, providerDeletionAuthorizationCacheGuardSQL); err != nil {
		return zero, err
	}
	rows, err := w.Query(ctx, lockProviderDeletionAuthorizationCacheSQL, p.authorizationCacheArgs()...)
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, err
		}
		return zero, identity.ForbiddenError{}
	}
	stored, err := scanAuthorizationCacheConsumer(rows)
	if err != nil || rows.Next() || rows.Err() != nil || stored.event != e.source.event {
		clear(stored.wire)
		return zero, identity.UnavailableError{}
	}
	rows.Close()
	upstream, err := readProviderDeletionAuthorizationConsumerRows(w.Query(ctx, recoverProviderDeletionAuthorizationConsumerApplicationSQL, p.authorizationApplicationArgs()...))
	defer clear(upstream.wire)
	if err != nil {
		clear(stored.wire)
		return zero, err
	}
	if source, err := p.verifyAuthorizationCacheSource(upstream); err != nil || source != e.source {
		clear(stored.wire)
		return zero, identity.UnavailableError{}
	}
	return stored, nil
}

func (p *providerDeletionSessionAckPhase) authorizationCacheSpec(epoch uint64, at time.Time) identity.LifecycleAcknowledgementSpecV1 {
	return identity.LifecycleAcknowledgementSpecV1{CascadeID: p.scope.CascadeID, Generation: p.scope.Generation,
		ConsumerID: providerDeletionAuthorizationCacheConsumerID, ContractVersion: p.service.deletion.ConsumerContracts[providerDeletionAuthorizationCacheConsumerID].Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: p.authorizationCache.source.event, EventSchemaMajor: 1,
		CheckpointVersion: epoch, MutationVersion: epoch, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}
}

func (p *providerDeletionSessionAckPhase) verifyAuthorizationCacheAcknowledgement(stored storedAuthorizationCacheConsumer) (identity.LifecycleAcknowledgementV1, error) {
	if stored.at == nil || !p.authorizationCache.matches(stored) {
		return identity.LifecycleAcknowledgementV1{}, identity.UnavailableError{}
	}
	return verifySignedProviderDeletionConsumerProof(stored.storedProviderDeletionSCIMConsumer,
		p.authorizationCacheSpec(stored.epoch, *stored.at), p.binding.CommandID, p.service.deletionAuthorizationCache.Keys)
}

func (p *providerDeletionSessionAckPhase) applyAuthorizationCacheAcknowledgement(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	stored, err := p.lockAuthorizationCache(ctx, w)
	defer clear(stored.wire)
	if err != nil {
		return zero, err
	}
	if !stored.pending() {
		return zero, identity.ConflictError{}
	}
	e := p.authorizationCache
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	keys := p.service.deletionAuthorizationCache
	ack, err := identity.SealLifecycleAcknowledgementV1(p.authorizationCacheSpec(e.observed.Version, now), keys.Keys[keys.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != keys.CurrentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	selected := p.service.deletion.ConsumerContracts[providerDeletionAuthorizationCacheConsumerID]
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	source, _ := base64.RawURLEncoding.Strict().DecodeString(string(e.source.command))
	n, err := w.Exec(ctx, updateProviderDeletionAuthorizationCacheSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(selected.Version), selected.Fingerprint[:], command, now, int64(keys.CurrentKeyVersion), wire, e.projection[:], source,
		strconv.FormatUint(e.observed.Version, 10))
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: p.transition().AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) checkAuthorizationCacheAcknowledgement(ctx context.Context, w kernel.Work) error {
	stored, err := p.lockAuthorizationCache(ctx, w)
	defer clear(stored.wire)
	if err != nil {
		return err
	}
	if stored.epoch != p.authorizationCache.observed.Version {
		return identity.UnavailableError{}
	}
	_, err = p.verifyAuthorizationCacheAcknowledgement(stored)
	return err
}
