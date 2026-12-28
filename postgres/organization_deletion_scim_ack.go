package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// OrganizationDeletionSCIMAcknowledgeAction is the action the host policy
// authorizes for the organization deletion service actor on one deleted
// organization's SCIM connection, as a resource of kernel.SCIMConnectionResource.
const OrganizationDeletionSCIMAcknowledgeAction = "identity.sso.directory-sync-scim-deletion-acknowledge.organization-deletion"

const organizationDeletionSCIMAcknowledgementSubject = "directory_sync"

// OrganizationDeletionSCIMAcknowledgementConfig selects the service actor's
// policy and the SSO producer keys. Acknowledgements is the same key ring the
// administrator's DirectorySyncService.WithSCIMDeletionAcknowledgements uses:
// both paths seal one proof format under one producer key.
type OrganizationDeletionSCIMAcknowledgementConfig struct {
	Authorization    authorization.Service
	Clock            clock.Clock
	MaximumDuration  time.Duration
	PolicyID         string
	PolicyVersion    uint64
	Coordinator      kernel.CoordinatorConfig
	Acknowledgements DirectorySyncSCIMDeletionAcknowledgementConfig
}

func (OrganizationDeletionSCIMAcknowledgementConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.OrganizationDeletionSCIMAcknowledgementConfig(redacted)"))
}
func (OrganizationDeletionSCIMAcknowledgementConfig) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.OrganizationDeletionSCIMAcknowledgementConfig(redacted)")
}
func (OrganizationDeletionSCIMAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (OrganizationDeletionSCIMAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// OrganizationDeletionSCIMAcknowledgement produces SSO's signed retirement
// proof for a deleted organization's SCIM connection deletion as the
// organization deletion service actor, which has no SSO administrator to run
// DirectorySyncService.AcknowledgeSCIMDeletionDirectorySource. A connection
// with a directory source has it permanently retired, exactly as the
// administrator's acknowledgement retires it; a connection without one has
// that absence recorded permanently. Either way the proof is the one the
// SCIM connection deletion cascade's SSO step accepts.
type OrganizationDeletionSCIMAcknowledgement struct {
	pool      *database.Pool
	cascade   *scimpostgres.OrganizationDeletionConnectionCascade
	config    OrganizationDeletionSCIMAcknowledgementConfig
	directory *kernel.Repository
}

// Format redacts the borrowed owners and keys.
func (*OrganizationDeletionSCIMAcknowledgement) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sso.postgres.OrganizationDeletionSCIMAcknowledgement(redacted)"))
}
func (*OrganizationDeletionSCIMAcknowledgement) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*OrganizationDeletionSCIMAcknowledgement) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewOrganizationDeletionSCIMAcknowledgement validates the configuration
// without I/O. Install OrganizationDeletionSCIMAcknowledgementMigrationSource
// before use. The cascade is the SCIM owner's organization deletion cascade
// for the same service actor.
func NewOrganizationDeletionSCIMAcknowledgement(pool *database.Pool, cascade *scimpostgres.OrganizationDeletionConnectionCascade,
	c OrganizationDeletionSCIMAcknowledgementConfig,
) (*OrganizationDeletionSCIMAcknowledgement, error) {
	if pool == nil || pool.Raw() == nil || cascade == nil || !providerID(string(cascade.Actor())) || c.MaximumDuration <= 0 || c.MaximumDuration > 5*time.Second ||
		!providerID(c.PolicyID) || c.PolicyVersion == 0 || c.Acknowledgements.CurrentKeyVersion == 0 || len(c.Acknowledgements.Keys) > 64 ||
		c.Acknowledgements.Keys[c.Acknowledgements.CurrentKeyVersion] == (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return nil, sso.ErrInvalidInput
	}
	for version, key := range c.Acknowledgements.Keys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, sso.ErrInvalidInput
		}
	}
	for _, owner := range []any{c.Clock, c.Authorization} {
		if owner == nil {
			return nil, sso.ErrInvalidInput
		}
		if v := reflect.ValueOf(owner); (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface || v.Kind() == reflect.Func) && v.IsNil() {
			return nil, sso.ErrInvalidInput
		}
	}
	coordinator := &c.Coordinator
	if coordinator.QueryPolicy == nil || coordinator.AdmissionPolicy == nil ||
		coordinator.QueryPolicy.PolicyVersion != c.PolicyVersion || coordinator.AdmissionPolicy.PolicyVersion != c.PolicyVersion {
		return nil, sso.ErrInvalidInput
	}
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	query, admission := *coordinator.QueryPolicy, *coordinator.AdmissionPolicy
	query.Authorization, admission.Authorization = c.Authorization, c.Authorization
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &admission
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	c.Acknowledgements.Keys = maps.Clone(c.Acknowledgements.Keys)
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.MaximumDuration})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	return &OrganizationDeletionSCIMAcknowledgement{pool: pool, cascade: cascade, config: c, directory: directory}, nil
}

// Acknowledge returns SSO's signed retirement proof for the pending SCIM
// connection deletion scope of a connection of the organization under
// deletion. A proof already stored for the same connection deletion, by this
// actor or by an administrator, is returned as stored without a command. A
// connection outside the deletion, an organization whose deletion is not
// pending, or an unauthorized actor is refused with sso.ErrForbidden before
// any command. A concurrent acknowledgement of the same deletion returns
// sso.ErrConflict; calling again returns the stored proof. Open directory
// sync work is sso.ErrConflict until it settles.
func (a *OrganizationDeletionSCIMAcknowledgement) Acknowledge(ctx context.Context, deletion scimpostgres.OrganizationDeletion,
	scope scimpostgres.ConnectionDeletionBulkScope,
) (out DirectorySyncSCIMDeletionAcknowledgement, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectorySyncSCIMDeletionAcknowledgement{}, sso.ErrUnavailable
		}
	}()
	if a == nil || ctx == nil {
		return out, sso.ErrInvalidInput
	}
	fields, err := a.cascade.SSOAcknowledgementFields(deletion, scope)
	if err != nil {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, a.config.MaximumDuration)
	defer cancel()
	if err := a.cascade.ObserveSSOAcknowledgement(ctx, deletion, scope); err != nil {
		return out, providerError(ctx, err)
	}
	caller, err := a.authorize(ctx, deletion, scope, a.config.Clock.Now().UTC())
	if err != nil {
		return out, err
	}
	if proof, present, err := a.storedProof(ctx, scimAckPoolRows(a.pool), scope); err != nil || present {
		if err != nil {
			return out, err
		}
		if _, err := a.authorize(ctx, deletion, scope, a.config.Clock.Now().UTC()); err != nil {
			return out, err
		}
		return proof, nil
	}
	// Open directory sync work is refused before any reservation, so the
	// deterministic command stays free for the retry once the work settles.
	// The Work checks it again under its locks.
	c := scope.Connection
	var open bool
	if err := a.pool.Raw().QueryRow(ctx, directoryRetirementHasOpenWorkSQL, string(c.TenantID), string(c.OrganizationID), string(c.ProviderID),
		string(c.ProviderConnectionID)).Scan(&open); err != nil {
		return out, storeError(ctx, err)
	}
	if open {
		return out, sso.ErrConflict
	}
	op := identity.SSOSCIMDeletionOrganizationDeletionOperation()
	// A refused attempt keeps its terminal outcome under its command, so a
	// retry moves to the next deterministic attempt; a committed one is found
	// by the stored proof above. Attempts are bounded.
	for attempt := uint32(0); attempt < maximumOrganizationDeletionAttempts; attempt++ {
		commandID, err := organizationDeletionSCIMAcknowledgementCommandID(deletion, scope, attempt)
		if err != nil {
			return out, err
		}
		binding := identity.CommandBinding{CommandID: commandID, TenantID: scope.Connection.TenantID, ActorID: a.cascade.Actor(),
			ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
			RecordID: string(scope.Connection.ProviderConnectionID), CorrelationID: string(deletion.CascadeID),
			PolicyID: a.config.PolicyID, PolicyVersion: a.config.PolicyVersion}
		phase := &organizationDeletionSCIMAcknowledgementPhase{owner: a, deletion: deletion, scope: scope, binding: binding}
		coordinator, registry, err := a.coordinator(phase)
		if err != nil {
			return out, providerError(ctx, err)
		}
		query := providerRecovery(binding)
		observed, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
		// A refused attempt's record comes back with its original refusal as
		// the error; it is this attempt's terminal outcome, not a refusal of
		// the observation.
		if err != nil && !(observed.Record.Binding.CommandID != "" && refusedAttempt(observed.Record.Outcome)) {
			return out, providerError(ctx, err)
		}
		if err == nil && observed.Validate() != nil {
			return out, sso.ErrUnavailable
		}
		if !observed.Absent {
			if observed.Record.Binding != binding {
				return out, sso.ErrForbidden
			}
			if refusedAttempt(observed.Record.Outcome) {
				continue
			}
			receipt, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
			return a.disclose(ctx, phase, receipt, err)
		}
		phase.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
		if err != nil {
			return out, providerError(ctx, err)
		}
		plan, err := phase.declare(registry, caller.Request.Environment.Time)
		if err != nil {
			return out, providerError(ctx, err)
		}
		receipt, owned, err := executeProviderFeatureCommand(ctx, coordinator, binding, phase.command, plan)
		if !owned && receipt.Binding.CommandID != "" {
			// A concurrent run owns the reservation: retry, and the stored proof
			// or the recovered command answers.
			return out, sso.ErrConflict
		}
		return a.disclose(ctx, phase, receipt, err)
	}
	return out, sso.ErrUnavailable
}

// maximumOrganizationDeletionAttempts bounds the refused attempts of one
// organization deletion command; exhausting them is a defect to report.
const maximumOrganizationDeletionAttempts = 32

// refusedAttempt reports an attempt that ended without committing: its
// command keeps that outcome, so the next attempt runs under a new one.
func refusedAttempt(outcome identity.CommitOutcome) bool {
	return outcome == identity.CommitOutcomeNotCommitted || outcome == identity.CommitOutcomeConflict
}

// organizationDeletionSCIMAcknowledgementCommandID is the one deterministic
// command per organization deletion and connection deletion: a retry finds
// the same command. Inputs are canonical bounded IDs with no NUL.
func organizationDeletionSCIMAcknowledgementCommandID(deletion scimpostgres.OrganizationDeletion, scope scimpostgres.ConnectionDeletionBulkScope, attempt uint32) (identity.CommandID, error) {
	c := scope.Connection
	digest := sha256.Sum256([]byte("sso/organization-deletion-scim-acknowledge/v1\x00" + string(c.TenantID) + "\x00" + string(c.OrganizationID) + "\x00" +
		string(c.ProviderID) + "\x00" + string(c.ProviderConnectionID) + "\x00" + string(scope.CascadeID) + "\x00" + strconv.FormatUint(scope.Generation, 10) +
		"\x00" + string(deletion.CascadeID) + "\x00" + strconv.FormatUint(deletion.Generation, 10) + "\x00" + strconv.FormatUint(uint64(attempt), 10)))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil {
		return "", sso.ErrUnavailable
	}
	return id, nil
}

// authorize decides the service actor's action on the exact connection at
// at, and returns the decision context the kernel's query policy checks.
func (a *OrganizationDeletionSCIMAcknowledgement) authorize(ctx context.Context, deletion scimpostgres.OrganizationDeletion,
	scope scimpostgres.ConnectionDeletionBulkScope, at time.Time,
) (authorization.DecisionContext, error) {
	c := scope.Connection
	decision := authorization.DecisionContext{PolicyRevision: authorization.Revision(a.config.PolicyVersion), Request: authorization.Request{
		Tenant:  authorization.TenantID(c.TenantID),
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(a.cascade.Actor())},
		Action:  OrganizationDeletionSCIMAcknowledgeAction,
		Resource: authorization.Resource{Type: kernel.SCIMConnectionResource, ID: authorization.ResourceID(c.ProviderConnectionID), Attributes: authorization.Attributes{
			"sso.organization":                 authorization.StringValue(string(c.OrganizationID)),
			"sso.provider":                     authorization.StringValue(string(c.ProviderID)),
			"scim.cascade-id":                  authorization.StringValue(string(scope.CascadeID)),
			"scim.generation":                  authorization.StringValue(strconv.FormatUint(scope.Generation, 10)),
			"organization-deletion.cascade":    authorization.StringValue(string(deletion.CascadeID)),
			"organization-deletion.generation": authorization.StringValue(strconv.FormatUint(deletion.Generation, 10)),
		}},
		Environment: authorization.Environment{Time: at},
	}}
	got, err := a.config.Authorization.Decide(ctx, decision.Clone())
	if err != nil {
		if cause := ctx.Err(); cause != nil {
			return authorization.DecisionContext{}, cause
		}
		return authorization.DecisionContext{}, sso.ErrUnavailable
	}
	if got.Outcome != authorization.Allow || got.Revision != decision.PolicyRevision {
		return authorization.DecisionContext{}, sso.ErrForbidden
	}
	return decision, nil
}

func (a *OrganizationDeletionSCIMAcknowledgement) coordinator(phase kernel.Contributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{a.directory, audits, outbox, phase})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(a.pool, registry, a.config.Coordinator)
	return coordinator, registry, err
}

// disclose returns the committed command's stored proof after current
// authorization. Any other outcome is not a success.
func (a *OrganizationDeletionSCIMAcknowledgement) disclose(ctx context.Context, p *organizationDeletionSCIMAcknowledgementPhase,
	receipt identity.CommandResult, failure error,
) (DirectorySyncSCIMDeletionAcknowledgement, error) {
	var zero DirectorySyncSCIMDeletionAcknowledgement
	if failure != nil {
		return zero, providerError(ctx, failure)
	}
	want := p.receipt()
	if receipt.Binding != p.binding || receipt.Validate() != nil || receipt.Feature == nil || *receipt.Feature != want {
		return zero, sso.ErrForbidden
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	proof, present, err := a.storedProof(ctx, scimAckPoolRows(a.pool), p.scope)
	if err != nil {
		return zero, err
	}
	if !present || proof.CommandID != p.binding.CommandID {
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if _, err := a.authorize(ctx, p.deletion, p.scope, a.config.Clock.Now().UTC()); err != nil {
		return zero, err
	}
	return proof, nil
}

// organizationDeletionSCIMAcknowledgementProofSQL reads the one proof stored
// for a connection deletion, from whichever producer and basis stored it.
const organizationDeletionSCIMAcknowledgementProofSQL = `SELECT tenant_id,organization_id,provider_id,connection_id,applied_command_id,acknowledgement,key_version,occurred_at
 FROM sso_providers.directory_sync_source_retirements WHERE cascade_id=$1 AND generation=$2::numeric
UNION ALL
SELECT tenant_id,organization_id,provider_id,connection_id,applied_command_id,acknowledgement,key_version,occurred_at
 FROM sso_providers.directory_sync_absent_source_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`

// storedProof returns the proof stored for scope's connection deletion. A
// stored proof for another connection, or one that does not verify under the
// producer keys as this deletion's proof, is never returned as present.
func (a *OrganizationDeletionSCIMAcknowledgement) storedProof(ctx context.Context, query func(context.Context, string, ...any) (organizationDeletionSCIMAcknowledgementRows, error),
	scope scimpostgres.ConnectionDeletionBulkScope,
) (DirectorySyncSCIMDeletionAcknowledgement, bool, error) {
	rows, err := query(ctx, organizationDeletionSCIMAcknowledgementProofSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		return DirectorySyncSCIMDeletionAcknowledgement{}, false, storeError(ctx, err)
	}
	return readOrganizationDeletionSCIMAcknowledgementProof(rows, scope, a.config.Acknowledgements.Keys)
}

type organizationDeletionSCIMAcknowledgementRows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}

func readOrganizationDeletionSCIMAcknowledgementProof(rows organizationDeletionSCIMAcknowledgementRows, scope scimpostgres.ConnectionDeletionBulkScope,
	keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (DirectorySyncSCIMDeletionAcknowledgement, bool, error) {
	defer rows.Close()
	var zero DirectorySyncSCIMDeletionAcknowledgement
	if !rows.Next() {
		return zero, false, rows.Err()
	}
	var tenant, org, provider, connection, commandID string
	var wire []byte
	var version int64
	var at time.Time
	defer func() { clear(wire) }()
	if err := rows.Scan(&tenant, &org, &provider, &connection, &commandID, &wire, &version, &at); err != nil || rows.Next() || rows.Err() != nil ||
		version <= 0 || version > math.MaxUint32 {
		return zero, false, sso.ErrUnavailable
	}
	c := scope.Connection
	if tenant != string(c.TenantID) || org != string(c.OrganizationID) || provider != string(c.ProviderID) || connection != string(c.ProviderConnectionID) {
		// The (cascade, generation) of one connection's deletion stored
		// against another connection is never this connection's proof.
		return zero, false, sso.ErrForbidden
	}
	id, err := identity.ParseCommandID(commandID)
	if err != nil {
		return zero, false, sso.ErrUnavailable
	}
	key, ok := keys[uint32(version)]
	if !ok {
		return zero, false, sso.ErrUnavailable
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, false, sso.ErrUnavailable
	}
	s := scimDeletionAcknowledgementProofSpec(scope, at)
	r := ack.Record()
	if r.CascadeID != s.CascadeID || r.Generation != s.Generation || r.ConsumerID != s.ConsumerID || r.ContractVersion != s.ContractVersion ||
		r.EventProfile != s.EventProfile || r.EventID != s.EventID || r.EventSchemaMajor != s.EventSchemaMajor || r.EventSchemaMinor != s.EventSchemaMinor ||
		r.CheckpointVersion != s.CheckpointVersion || r.MutationVersion != s.MutationVersion || r.Status != s.Status || r.LimitationCode != s.LimitationCode ||
		r.OccurredAtMicroseconds != s.OccurredAtMicroseconds || r.EvidenceKeyVersion != uint32(version) {
		return zero, false, sso.ErrUnavailable
	}
	return DirectorySyncSCIMDeletionAcknowledgement{CommandID: id, Acknowledgement: ack}, true, nil
}

// scimDeletionAcknowledgementProofSpec is the SSO retirement proof of a SCIM
// connection deletion: the administrator's and the service actor's proofs
// share it exactly.
func scimDeletionAcknowledgementProofSpec(d scimpostgres.ConnectionDeletionBulkScope, at time.Time) identity.LifecycleAcknowledgementSpecV1 {
	return identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(d.CascadeID), Generation: d.Generation,
		ConsumerID: "sso", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: d.TriggerEventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}
}

type organizationDeletionSCIMAcknowledgementPhase struct {
	owner    *OrganizationDeletionSCIMAcknowledgement
	deletion scimpostgres.OrganizationDeletion
	scope    scimpostgres.ConnectionDeletionBulkScope
	binding  identity.CommandBinding
	command  identity.Command
}

var _ kernel.FeatureCommitContributor = (*organizationDeletionSCIMAcknowledgementPhase)(nil)

func (*organizationDeletionSCIMAcknowledgementPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SSOSCIMDeletionOrganizationDeletionRegistration().Contributor
}

func (*organizationDeletionSCIMAcknowledgementPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SSOSCIMDeletionOrganizationDeletionRegistration().Operation}
}

func (p *organizationDeletionSCIMAcknowledgementPhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "sso.directory_sync.scim_deletion_acknowledged.v1", BeforeVersion: p.scope.AggregateVersion, AfterVersion: p.scope.AggregateVersion}
}

func (p *organizationDeletionSCIMAcknowledgementPhase) receipt() identity.FeatureReceipt {
	return identity.FeatureReceipt{Operation: identity.SSOSCIMDeletionOrganizationDeletionOperation(), BeforeVersion: p.scope.AggregateVersion, AfterVersion: p.scope.AggregateVersion}
}

// declare plans one protected audit naming the service actor and the
// organization deletion it serves, against the connection's directory
// source at the connection's unchanged version.
func (p *organizationDeletionSCIMAcknowledgementPhase) declare(registry *kernel.ContributorRegistry, at time.Time) (kernel.CommandPlan, error) {
	b, feature, lifecycle := p.binding, kernel.SSOSCIMDeletionOrganizationDeletionRegistration(), p.lifecycle()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	version := strconv.FormatUint(p.scope.AggregateVersion, 10)
	record, err := builder.Build(audit.RecordInput{OccurredAt: at, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: organizationDeletionSCIMAcknowledgementSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": organizationDeletionSCIMAcknowledgementSubject, "aggregate.id": b.RecordID,
			"aggregate.before_version": version, "aggregate.after_version": version, "retention.class": "protected",
			"organization_deletion.organization": string(p.scope.Connection.OrganizationID),
			"organization_deletion.cascade":      string(p.deletion.CascadeID),
			"organization_deletion.generation":   strconv.FormatUint(p.deletion.Generation, 10)}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, feature.Operation, organizationDeletionSCIMAcknowledgementSubject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &feature, SubjectType: organizationDeletionSCIMAcknowledgementSubject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}}, nil
}

func (p *organizationDeletionSCIMAcknowledgementPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != kernel.SSOSCIMDeletionOrganizationDeletionRegistration() ||
		plan.SubjectType != organizationDeletionSCIMAcknowledgementSubject || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != p.binding.OperationID || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	return nil
}

// organizationDeletionSCIMSourceBasis is what the Work found the connection's
// directory source to be.
type organizationDeletionSCIMSourceBasis int

const (
	organizationDeletionSCIMSourceRetired organizationDeletionSCIMSourceBasis = iota + 1
	organizationDeletionSCIMSourceAbsent
)

const organizationDeletionSCIMSourceLockSQL = `SELECT pg_catalog.pg_advisory_xact_lock(sso_providers.directory_source_lock_key($1,$2,$3)) IS NOT NULL`

const organizationDeletionSCIMProviderLockSQL = `SELECT true FROM sso_providers.providers
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 FOR NO KEY UPDATE`

// fence takes, in order and never an organization lock before a provider
// lock: the SCIM owner's pending connection deletion, the directory source's
// advisory lock, the provider row if one exists, and last the organization
// owner's pending deletion. It reports the source's basis: retired when the
// provider exists and no directory sync work is open, absent when neither a
// provider nor a managed binding exists.
func (p *organizationDeletionSCIMAcknowledgementPhase) fence(ctx context.Context, w kernel.Work, command identity.Command) (organizationDeletionSCIMSourceBasis, error) {
	if command != p.command {
		return 0, identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return 0, err
	}
	managed, err := p.owner.cascade.RequirePendingDeletionForSSOAcknowledgement(ctx, w, p, command, p.deletion, p.scope)
	if err != nil {
		return 0, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return 0, err
	}
	if _, err := p.owner.authorize(ctx, p.deletion, p.scope, now.UTC()); err != nil {
		return 0, identity.ForbiddenError{}
	}
	c := p.scope.Connection
	source := []any{string(c.TenantID), string(c.OrganizationID), string(c.ProviderID)}
	var locked bool
	if present, err := readOrganizationDeletionSCIMFlag(w.Query(ctx, organizationDeletionSCIMSourceLockSQL, source...))(&locked); err != nil || !present || !locked {
		if err != nil {
			return 0, err
		}
		return 0, identity.UnavailableError{}
	}
	// A separate statement after the lock wait reads a fresh snapshot.
	var provider bool
	present, err := readOrganizationDeletionSCIMFlag(w.Query(ctx, organizationDeletionSCIMProviderLockSQL, source...))(&provider)
	if err != nil {
		return 0, err
	}
	basis := organizationDeletionSCIMSourceAbsent
	if present {
		var open bool
		found, err := readOrganizationDeletionSCIMFlag(w.Query(ctx, directoryRetirementHasOpenWorkSQL, append(source, string(c.ProviderConnectionID))...))(&open)
		if err != nil {
			return 0, err
		}
		if !found {
			return 0, identity.UnavailableError{}
		}
		if open {
			return 0, identity.ConflictError{}
		}
		basis = organizationDeletionSCIMSourceRetired
	} else if managed {
		// A managed connection always has its SSO provider; its absence is
		// not a fact this proof may record.
		return 0, identity.UnavailableError{}
	}
	if err := p.owner.cascade.RequireOrganizationDeletionForSSOAcknowledgement(ctx, w, p, p.deletion, p.scope); err != nil {
		return 0, err
	}
	return basis, nil
}

func readOrganizationDeletionSCIMFlag(rows organizationDeletionSCIMAcknowledgementRows, err error) func(*bool) (bool, error) {
	return func(value *bool) (bool, error) {
		if err != nil {
			return false, err
		}
		defer rows.Close()
		if !rows.Next() {
			return false, rows.Err()
		}
		if err := rows.Scan(value); err != nil {
			return false, err
		}
		if rows.Next() {
			return false, identity.UnavailableError{}
		}
		return true, rows.Err()
	}
}

const organizationDeletionSCIMAbsentInsertSQL = `INSERT INTO sso_providers.directory_sync_absent_source_acknowledgements
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 VALUES ($1,$2,$3,$4,$5,$6::numeric,$7,$8,$9,$10) ON CONFLICT DO NOTHING`

func (p *organizationDeletionSCIMAcknowledgementPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	basis, err := p.fence(ctx, w, command)
	if err != nil {
		return zero, err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	keys := p.owner.config.Acknowledgements
	ack, err := identity.SealLifecycleAcknowledgementV1(scimDeletionAcknowledgementProofSpec(p.scope, at), keys.Keys[keys.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != keys.CurrentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	insert := directoryAckInsertRetirementSQL
	if basis == organizationDeletionSCIMSourceAbsent {
		insert = organizationDeletionSCIMAbsentInsertSQL
	}
	c := p.scope.Connection
	count, err := w.Exec(ctx, insert, string(c.TenantID), string(c.OrganizationID), string(c.ProviderID), string(c.ProviderConnectionID),
		string(p.scope.CascadeID), strconv.FormatUint(p.scope.Generation, 10), string(p.binding.CommandID), wire, int64(keys.CurrentKeyVersion), at)
	if err != nil {
		return zero, err
	}
	if count != 1 {
		// Another producer stored this connection's proof first: retry, and
		// its stored proof answers.
		return zero, identity.ConflictError{}
	}
	return p.receipt(), nil
}

func (p *organizationDeletionSCIMAcknowledgementPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if _, err := p.fence(ctx, w, command); err != nil {
		return err
	}
	proof, present, err := p.owner.storedProof(ctx, scimAckWorkRows(w.Query), p.scope)
	if err != nil || !present || proof.CommandID != p.binding.CommandID {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *organizationDeletionSCIMAcknowledgementPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != kernel.SSOSCIMDeletionOrganizationDeletionRegistration() || lifecycle != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	proof, present, err := p.owner.storedProof(ctx, scimAckWorkRows(w.Query), p.scope)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !present || proof.CommandID != p.binding.CommandID {
		return kernel.RecoveryNotCommitted, nil
	}
	return kernel.RecoveryCommitted, nil
}

func scimAckPoolRows(pool *database.Pool) func(context.Context, string, ...any) (organizationDeletionSCIMAcknowledgementRows, error) {
	return func(ctx context.Context, sql string, args ...any) (organizationDeletionSCIMAcknowledgementRows, error) {
		return pool.Raw().Query(ctx, sql, args...)
	}
}

func scimAckWorkRows(query func(context.Context, string, ...any) (*kernel.WorkRows, error)) func(context.Context, string, ...any) (organizationDeletionSCIMAcknowledgementRows, error) {
	return func(ctx context.Context, sql string, args ...any) (organizationDeletionSCIMAcknowledgementRows, error) {
		return query(ctx, sql, args...)
	}
}
