package postgres

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

func providerDeletionFeatureOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: providerDeleteOperation,
		SchemaID: "sso-provider-delete-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// Decode the existing committed command_effects.binding representation. The
// current reconciler's actor and policy authorize a different command and must
// never substitute for the original actor or policy in audit recovery.
func decodeProviderDeletionAuditBinding(raw []byte, tenant identity.TenantID, provider sso.ProviderID, command identity.CommandID) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	var stored providerStoredBinding
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal(raw, &stored) != nil {
		return zero, identity.UnavailableError{}
	}
	canonical, err := json.Marshal(stored)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, identity.UnavailableError{}
	}
	b := identity.CommandBinding(stored)
	if b.ValidateFor(providerDeletionFeatureOperation()) != nil || b.CommandID != command || b.TenantID != tenant ||
		b.RecordID != string(provider) || b.ActorKind != authorization.SubjectUser || b.UserID != identity.UserID(b.ActorID) || b.CorrelationID != string(command) {
		return zero, identity.UnavailableError{}
	}
	return b, nil
}

const providerDeletionAuditScopeSQL = ` FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1
 AND u.consumer_id='audit' AND u.state IN ('pending','applied') AND u.contract_version=$7 AND u.contract_fingerprint=$8`

const selectProviderDeletionAuditOriginalSQL = `SELECT e.binding,e.command_id,c.trigger_event_id,c.aggregate_version::text,c.requested_at` + providerDeletionAuditScopeSQL

type providerDeletionAuditOriginal struct {
	binding identity.CommandBinding
	event   string
	digest  [32]byte
}

func readProviderDeletionAuditOriginal(row interface{ Scan(...any) error }, tenant identity.TenantID, provider sso.ProviderID) (providerDeletionAuditOriginal, error) {
	var out providerDeletionAuditOriginal
	var wire []byte
	var command, event, aggregateVersion string
	var requested time.Time
	err := row.Scan(&wire, &command, &event, &aggregateVersion, &requested)
	defer clear(wire)
	if err != nil {
		return out, err
	}
	id, err := identity.ParseCommandID(command)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	binding, err := decodeProviderDeletionAuditBinding(wire, tenant, provider, id)
	if err != nil {
		return out, err
	}
	version, err := strconv.ParseUint(aggregateVersion, 10, 64)
	if err != nil || version < 2 || len(event) != 64 || requested.IsZero() {
		return out, identity.UnavailableError{}
	}
	var rawEvent [32]byte
	n, err := hex.Decode(rawEvent[:], []byte(event))
	if err != nil || n != len(rawEvent) || rawEvent == ([32]byte{}) || hex.EncodeToString(rawEvent[:]) != event {
		return out, identity.UnavailableError{}
	}
	digest, err := providerDeletionOriginalAuditDigest(binding, requested, version)
	if err != nil {
		return out, err
	}
	return providerDeletionAuditOriginal{binding: binding, event: event, digest: digest}, nil
}

func providerDeletionOriginalAuditDigest(b identity.CommandBinding, requested time.Time, after uint64) ([32]byte, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return [32]byte{}, identity.UnavailableError{}
	}
	op := providerDeletionFeatureOperation()
	seed, err := builder.Build(audit.RecordInput{
		OccurredAt: requested, Action: op.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: "sso_provider", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "sso_provider", "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(after-1, 10), "aggregate.after_version": strconv.FormatUint(after, 10), "retention.class": "protected"},
	})
	if err != nil {
		return [32]byte{}, identity.UnavailableError{}
	}
	return kernel.FeatureAuditBindingDigest(b, op, "sso_provider", seed)
}
