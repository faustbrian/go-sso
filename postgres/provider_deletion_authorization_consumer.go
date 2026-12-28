package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

const providerDeletionAuthorizationConsumerID = "authorization"

// ProviderDeletionAuthorizationAcknowledgementConfig selects the authorization
// application signer. Keep verification keys for as long as their proofs can be
// replayed; the service does not retain the caller's map.
type ProviderDeletionAuthorizationAcknowledgementConfig struct {
	// CurrentKeyVersion selects the key for new acknowledgements.
	CurrentKeyVersion uint32
	// Keys contains the signer and retained verification keys by version.
	Keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format redacts the signing configuration.
func (ProviderDeletionAuthorizationAcknowledgementConfig) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.postgres.ProviderDeletionAuthorizationAcknowledgementConfig(redacted)"))
}

// MarshalJSON refuses to serialize the signing configuration.
func (ProviderDeletionAuthorizationAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionAuthorizationAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// WithProviderDeletionAuthorizationConsumerApplication enables only the
// native authorization acknowledgement writer. First select the organization
// acknowledgement verifier, and install both phases of the authorization
// consumer migration. No authorization cache or subject epoch owner is selected.
func (s *ProviderService) WithProviderDeletionAuthorizationConsumerApplication(c ProviderDeletionAuthorizationAcknowledgementConfig) (*ProviderService, error) {
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if s == nil || s.pool == nil || s.deletion == nil || s.config.Organizations == nil || s.deletionOrganizationAck == nil ||
		c.CurrentKeyVersion == 0 || len(c.Keys) > 64 || c.Keys[c.CurrentKeyVersion] == missing {
		return nil, sso.ErrInvalidInput
	}
	for version, key := range c.Keys {
		if version == 0 || key == missing {
			return nil, sso.ErrInvalidInput
		}
	}
	bound := *s
	c.Keys = maps.Clone(c.Keys)
	bound.deletionAuthorizationAck = &c
	return &bound, nil
}

// ProviderDeletionAuthorizationConsumerApplicationResult reports the native
// command outcome and, only on verified commit, its retained acknowledgement.
type ProviderDeletionAuthorizationConsumerApplicationResult struct {
	// Command includes the native commit outcome and recovery identity.
	Command identity.CommandResult
	// Acknowledgement is the exact retained proof on successful application or replay.
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// ApplyProviderDeletionAuthorizationAcknowledgement closes only native
// authorization for an admitted provider deletion. It requires the signed
// applied organization proof and its exact exhausted batch, not a cursor or
// absence of roles. Native permission checks read current organization roles;
// this does not acknowledge authorization/valkey or advance subject epochs. It writes
// the signed receipt, lifecycle event and audit together. After an uncertain
// reply, repeat the exact inputs; failed selects only a proved noncommit.
func (s *ProviderService) ApplyProviderDeletionAuthorizationAcknowledgement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionAuthorizationConsumerApplicationResult, error) {
	var out ProviderDeletionAuthorizationConsumerApplicationResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, failed)
	if err != nil {
		return out, err
	}
	if s.deletionAuthorizationAck == nil || s.deletionOrganizationAck == nil {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	phase, err := s.openProviderDeletionOrganization(ctx, provider, parsed, generation, 0, failed)
	if err != nil {
		return out, err
	}
	receipt, found, err := s.config.Organizations.ObserveSSOProviderRoleRetirementTerminalReceipt(ctx, phase.orgRoles.scope)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if !found {
		if _, err := s.admitDelete(ctx); err != nil {
			return out, err
		}
		return out, sso.ErrConflict
	}
	source := receipt.Scope
	source.ExpectedRevision = 0
	if source != phase.orgRoles.scope || receipt.Result.Revision == 0 || receipt.Scope.ExpectedRevision != receipt.Result.Revision-1 ||
		!receipt.Result.Exhausted || receipt.Result.Retired >= 64 {
		return out, sso.ErrUnavailable
	}
	var stored storedProviderDeletionAuthorizationConsumer
	err = stored.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionAuthorizationConsumerApplicationSQL, phase.authorizationApplicationArgs()...))
	defer clear(stored.wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, sso.ErrForbidden
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	if !stored.matchesSource(source) {
		return out, sso.ErrForbidden
	}
	phase.authorizationApplication = &providerDeletionAuthorizationApplicationEvidence{receipt: receipt, event: stored.event}
	var original storedProviderDeletionOrganizationConsumer
	err = original.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionOrganizationConsumerApplicationSQL, phase.organizationRetirementArgs()...))
	defer clear(original.wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if original.pending() {
		return out, sso.ErrConflict
	}
	if err := phase.verifyAuthorizationOrganizationSource(original); err != nil {
		return out, providerError(ctx, err)
	}
	var retained bool
	if err := s.pool.Raw().QueryRow(ctx, providerDeletionAuthorizationSourceRetentionSQL).Scan(&retained); err != nil {
		return out, providerError(ctx, err)
	}
	if !retained {
		return out, sso.ErrUnavailable
	}
	phase.authorizationApplication.organizationCommand = identity.CommandID(base64.RawURLEncoding.EncodeToString(original.command))
	out.Command, err = phase.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionAuthorizationConsumerApplicationResult{}, err
	}
	var applied storedProviderDeletionAuthorizationConsumer
	err = applied.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionAuthorizationConsumerApplicationSQL, phase.authorizationApplicationArgs()...))
	defer clear(applied.wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	ack, err := phase.verifyAuthorizationApplication(applied)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionAuthorizationConsumerApplicationResult{}, err
	}
	out.Acknowledgement = ack
	return out, nil
}

type providerDeletionAuthorizationApplicationEvidence struct {
	receipt             organizationpg.SSOProviderDeletionRoleRetirementReceipt
	event               string
	organizationCommand identity.CommandID
}

func (e *providerDeletionAuthorizationApplicationEvidence) fields() []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "provider.authorization-organization-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(e.organizationCommand)}},
		{Name: "provider.authorization-terminal-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(e.receipt.CommandID)}},
		{Name: "provider.authorization-terminal-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: e.receipt.Result.Revision}},
		{Name: "provider.authorization-trigger-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: e.event}},
	}
}

const selectProviderDeletionAuthorizationConsumerApplicationSQL = `SELECT c.aggregate_version::text,COALESCE(p.metadata_mapping_version,p.mapping_version)::text,
 c.trigger_event_id,u.state,u.applied_command_id,u.applied_at,u.authorization_ack_batch_command_id,
 u.authorization_ack_key_version,u.authorization_acknowledgement` + providerDeletionAuthorizationScopeSQL

const providerDeletionAuthorizationScopeSQL = `
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1
 AND u.consumer_id='authorization' AND u.state IN ('pending','applied')
 AND u.contract_version=$7 AND u.contract_fingerprint=$8`

type storedProviderDeletionAuthorizationConsumer struct {
	source     providerDeletionOrganizationSource
	event      string
	state      string
	command    []byte
	at         *time.Time
	batch      []byte
	keyVersion *int64
	wire       []byte
}

func (s *storedProviderDeletionAuthorizationConsumer) scan(row interface{ Scan(...any) error }) error {
	var generation, mapping string
	if err := row.Scan(&generation, &mapping, &s.event, &s.state, &s.command, &s.at, &s.batch, &s.keyVersion, &s.wire); err != nil {
		return err
	}
	var err error
	s.source, err = parseProviderDeletionOrganizationSource(generation, mapping)
	return err
}

func (s storedProviderDeletionAuthorizationConsumer) matchesSource(scope organizationpg.SSOProviderDeletionRoleRetirementScope) bool {
	return s.source.generation == scope.SourceGeneration && s.source.mappingVersion == scope.MappingVersion
}

func (s storedProviderDeletionAuthorizationConsumer) pending() bool {
	return s.state == "pending" && s.command == nil && s.at == nil && s.batch == nil && s.keyVersion == nil && s.wire == nil
}
