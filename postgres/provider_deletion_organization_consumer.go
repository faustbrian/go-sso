package postgres

import (
	"context"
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

const providerDeletionOrganizationConsumerID = "organization"

// ProviderDeletionOrganizationAcknowledgementConfig selects the organization
// application signer. Keep verification keys for as long as their proofs can be
// replayed; the service does not retain the caller's map.
type ProviderDeletionOrganizationAcknowledgementConfig struct {
	// CurrentKeyVersion selects the key for new acknowledgements.
	CurrentKeyVersion uint32
	// Keys contains the signer and retained verification keys by version.
	Keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format redacts the signing configuration.
func (ProviderDeletionOrganizationAcknowledgementConfig) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.postgres.ProviderDeletionOrganizationAcknowledgementConfig(redacted)"))
}

// MarshalJSON refuses to serialize the signing configuration.
func (ProviderDeletionOrganizationAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionOrganizationAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// WithProviderDeletionOrganizationConsumerApplication enables only the
// organization acknowledgement writer. Install both organization retirement
// histories and both phases of the SSO consumer migration before use.
func (s *ProviderService) WithProviderDeletionOrganizationConsumerApplication(c ProviderDeletionOrganizationAcknowledgementConfig) (*ProviderService, error) {
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if s == nil || s.pool == nil || s.deletion == nil || s.config.Organizations == nil ||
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
	bound.deletionOrganizationAck = &c
	return &bound, nil
}

// ProviderDeletionOrganizationConsumerApplicationResult reports the native
// command outcome and, only on verified commit, its retained acknowledgement.
type ProviderDeletionOrganizationConsumerApplicationResult struct {
	// Command includes the native commit outcome and recovery identity.
	Command identity.CommandResult
	// Acknowledgement is the exact retained proof on successful application or replay.
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// ApplyProviderDeletionOrganizationAcknowledgement closes only the organization
// consumer of an admitted provider deletion. It requires an exact exhausted
// batch from the organization store, not merely an advanced cursor. It writes
// the signed receipt, lifecycle event and audit together. After an uncertain
// reply, repeat the exact inputs; failed selects only a proved noncommit.
func (s *ProviderService) ApplyProviderDeletionOrganizationAcknowledgement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionOrganizationConsumerApplicationResult, error) {
	var out ProviderDeletionOrganizationConsumerApplicationResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, failed)
	if err != nil {
		return out, err
	}
	if s.deletionOrganizationAck == nil {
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
	var stored storedProviderDeletionOrganizationConsumer
	err = stored.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionOrganizationConsumerApplicationSQL, phase.organizationRetirementArgs()...))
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
	phase.organizationApplication = &providerDeletionOrganizationApplicationEvidence{receipt: receipt, event: stored.event}
	out.Command, err = phase.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionOrganizationConsumerApplicationResult{}, err
	}
	var applied storedProviderDeletionOrganizationConsumer
	err = applied.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionOrganizationConsumerApplicationSQL, phase.organizationRetirementArgs()...))
	defer clear(applied.wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	ack, err := phase.verifyOrganizationApplication(applied)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionOrganizationConsumerApplicationResult{}, err
	}
	out.Acknowledgement = ack
	return out, nil
}

type providerDeletionOrganizationApplicationEvidence struct {
	receipt organizationpg.SSOProviderDeletionRoleRetirementReceipt
	event   string
}

func (e *providerDeletionOrganizationApplicationEvidence) fields() []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "provider.organization-terminal-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(e.receipt.CommandID)}},
		{Name: "provider.organization-terminal-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: e.receipt.Result.Revision}},
		{Name: "provider.organization-trigger-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: e.event}},
	}
}

const selectProviderDeletionOrganizationConsumerApplicationSQL = `SELECT c.aggregate_version::text,COALESCE(p.metadata_mapping_version,p.mapping_version)::text,
 c.trigger_event_id,u.state,u.applied_command_id,u.applied_at,u.organization_ack_batch_command_id,
 u.organization_ack_key_version,u.organization_acknowledgement` + providerDeletionOrganizationScopeSQL

type storedProviderDeletionOrganizationConsumer struct {
	source     providerDeletionOrganizationSource
	event      string
	state      string
	command    []byte
	at         *time.Time
	batch      []byte
	keyVersion *int64
	wire       []byte
}

func (s *storedProviderDeletionOrganizationConsumer) scan(row interface{ Scan(...any) error }) error {
	var generation, mapping string
	if err := row.Scan(&generation, &mapping, &s.event, &s.state, &s.command, &s.at, &s.batch, &s.keyVersion, &s.wire); err != nil {
		return err
	}
	var err error
	s.source, err = parseProviderDeletionOrganizationSource(generation, mapping)
	return err
}

func (s storedProviderDeletionOrganizationConsumer) matchesSource(scope organizationpg.SSOProviderDeletionRoleRetirementScope) bool {
	return s.source.generation == scope.SourceGeneration && s.source.mappingVersion == scope.MappingVersion
}

func (s storedProviderDeletionOrganizationConsumer) pending() bool {
	return s.state == "pending" && s.command == nil && s.at == nil && s.batch == nil && s.keyVersion == nil && s.wire == nil
}
