package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

const (
	directorySourcePassSubject     = "directory_sync_generation"
	directorySourcePassFinishEvent = "directory_sync.source_pass_finished.v1"
)

// DirectorySourcePassFinishResult contains only the native finished generation
// and its original committed receipt, never the source cursor or authority.
type DirectorySourcePassFinishResult struct {
	Generation DirectorySyncGeneration
	Completion sso.Completion
}

// FinishSourcePass finishes the exact retained generation after both source
// inventories are exhausted and their selected page effects have settled.
// This does not prune absent Groups or prove full-directory equality.
// Install the source-pass frontier and original custody migrations before
// using this opt-in service. It accepts no source credentials, new cursors,
// or assertions of completeness. Recovering a committed result requires
// current service-account authority, even after the original cutoff expires.
func (s *DirectoryMixedSyncService) FinishSourcePass(ctx context.Context, id identity.CommandID, provider sso.ProviderID) (out DirectorySourcePassFinishResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectorySourcePassFinishResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || s.custody == nil || ctx == nil || !providerID(string(provider)) {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return out, sso.ErrInvalidInput
	}
	core := s.core
	ctx, cancel := context.WithTimeout(ctx, core.scope.MaximumDuration)
	defer cancel()
	scope := scim.Scope{TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID, ProviderID: string(provider), ConnectionID: core.scope.ConnectionID}
	return core.finishRetainedDirectorySourcePass(ctx, scope, id, provider)
}

func directorySourcePassFinishCommandID(scope scim.Scope, id identity.CommandID) (identity.CommandID, error) {
	// Inputs are canonical bounded IDs and contain no NUL. The generation and
	// configured scope, not changing policy, row versions or keys, own retries.
	framed := "sso/directory-sync-source-pass-finish/v1\x00" + string(scope.TenantID) + "\x00" +
		string(scope.OrganizationID) + "\x00" + scope.ProviderID + "\x00" + scope.ConnectionID + "\x00" + string(id)
	digest := sha256.Sum256([]byte(framed))
	commandID, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || commandID == id {
		return "", sso.ErrInvalidInput
	}
	return commandID, nil
}

func (s *DirectoryGroupSyncService) finishRetainedDirectorySourcePass(ctx context.Context, scope scim.Scope,
	id identity.CommandID, provider sso.ProviderID) (out DirectorySourcePassFinishResult, err error) {
	actor, err := s.config.Source.ConfiguredDirectorySourceActor(scope)
	if err != nil {
		return out, providerError(ctx, err)
	}
	commandID, err := directorySourcePassFinishCommandID(scope, id)
	if err != nil {
		return out, err
	}
	op := identity.SSODirectorySyncSourcePassFinishOperation()
	binding := identity.CommandBinding{TenantID: scope.TenantID, ActorID: actor, ActorKind: authorization.SubjectServiceAccount,
		CommandID: commandID, RecordID: string(id), CorrelationID: string(commandID), PolicyID: s.scope.PolicyID,
		PolicyVersion: s.scope.PolicyVersion, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion}
	caller, admission, err := s.authorizeDirectorySourcePass(ctx, scope, binding)
	if err != nil {
		return out, err
	}
	phase := &directorySourcePassFinishPhase{service: s, binding: binding, admission: admission}
	coordinator, registry, err := s.directorySourcePassCoordinator(phase)
	if err != nil {
		return out, providerError(ctx, err)
	}
	query := providerRecovery(binding)
	observed, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if observed.Validate() != nil {
		return out, sso.ErrUnavailable
	}
	if !observed.Absent {
		retained := observed.Record.Binding
		if providerRecovery(retained) != query || retained.AnonymousFlowID != "" || retained.SchemaID != op.SchemaID || retained.SchemaVersion != op.SchemaVersion {
			return out, sso.ErrForbidden
		}
		phase.binding = retained
		receipt, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
		return s.discloseDirectorySourcePassFinish(ctx, scope, phase.binding, receipt, err)
	}
	if err := phase.prepareDirectorySourcePassFinish(ctx, scope, id, provider); err != nil {
		return out, err
	}
	plan, err := directorySourcePassPlan(registry, phase.binding, phase.registration(), phase.lifecycle(), caller.Request.Environment.Time)
	if err != nil {
		return out, providerError(ctx, err)
	}
	workCtx, stop := context.WithDeadline(ctx, phase.frontier.validUntil)
	defer stop()
	receipt, owned, err := executeProviderFeatureCommand(workCtx, coordinator, binding, phase.command, plan)
	if !owned && receipt.Binding.CommandID != "" {
		// A reservation race is neither our receipt nor authoritative absence.
		// Retry through scoped admission and recovery before any disclosure.
		return out, sso.ErrDirectoryReconciliation
	}
	return s.discloseDirectorySourcePassFinish(ctx, scope, binding, receipt, err)
}

func (s *DirectoryGroupSyncService) authorizeDirectorySourcePass(ctx context.Context, scope scim.Scope,
	b identity.CommandBinding) (authorization.DecisionContext, directoryEdgeAdmission, error) {
	policyScope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(scope.TenantID), PolicyNamespace: s.config.AuthorityNamespace,
		SubjectID: authorization.SubjectID(b.ActorID)}
	epoch, err := s.authority.Get(ctx, policyScope)
	if err != nil || epoch.Version == 0 {
		return authorization.DecisionContext{}, directoryEdgeAdmission{}, sso.ErrForbidden
	}
	decision := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.scope.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(scope.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(b.ActorID)},
		Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: kernel.SSODirectorySyncGenerationResource,
			ID: authorization.ResourceID(b.RecordID), Attributes: authorization.Attributes{
				"sso.organization": authorization.StringValue(string(scope.OrganizationID)), "sso.provider": authorization.StringValue(scope.ProviderID),
				"sso.connection": authorization.StringValue(scope.ConnectionID),
			}}, Environment: authorization.Environment{Time: s.scope.Clock.Now().UTC()},
	}}
	evidence, err := s.config.ApplyAuthorization.ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), epoch.Version)
	if err != nil {
		return authorization.DecisionContext{}, directoryEdgeAdmission{}, providerError(ctx, err)
	}
	if !reflect.DeepEqual(evidence.Context, decision) || evidence.Decision.Outcome != authorization.Allow || evidence.Decision.Revision != decision.PolicyRevision ||
		evidence.ActorAuthorizationVersion != epoch.Version || !s.scope.Clock.Now().Before(evidence.ValidUntil) {
		return authorization.DecisionContext{}, directoryEdgeAdmission{}, sso.ErrForbidden
	}
	return decision, directoryEdgeAdmission{scope: policyScope, epoch: epoch.Version, validUntil: evidence.ValidUntil}, nil
}

func (s *DirectoryGroupSyncService) directorySourcePassCoordinator(phase kernel.Contributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, audits, outbox, phase})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.scope.Coordinator)
	return coordinator, registry, err
}

func (p *directorySourcePassFinishPhase) prepareDirectorySourcePassFinish(ctx context.Context, scope scim.Scope, id identity.CommandID, provider sso.ProviderID) error {
	core := p.service
	stored, err := readDirectoryGeneration(ctx, core.pool, id, scope.TenantID, string(scope.OrganizationID), scope.ConnectionID)
	if err != nil {
		return providerError(ctx, err)
	}
	g := stored.current
	if g.Provider != provider || g.Mode != DirectorySyncApply {
		return sso.ErrForbidden
	}
	if g.State != DirectorySyncRunning || g.Version == math.MaxUint64 {
		return sso.ErrDirectoryReconciliation
	}
	p.key = directorySourcePassGeneration{scope: scope, generation: g}
	frontier, err := inspectDirectorySourcePassFinishFrontier(ctx, core, p.key)
	if err != nil {
		return err
	}
	p.frontier = frontier
	p.custody, err = core.config.Source.PrepareDirectorySourcePassFinishCustody(ctx, frontier.terminal)
	if err != nil {
		return providerError(ctx, err)
	}
	fields, err := p.custody.Fields()
	if err != nil {
		return providerError(ctx, err)
	}
	expected, err := scimpostgres.DirectorySourcePassEpochField(scimpostgres.DirectorySourceEpoch{Scope: scope,
		ConnectionVersion: frontier.connectionVersion, Revision: frontier.epoch})
	if err != nil || len(fields) != 2 || fields[1].Name != expected.Name || fields[1].Value.Kind != expected.Value.Kind ||
		!bytes.Equal(fields[1].Value.Bytes, expected.Value.Bytes) {
		return sso.ErrForbidden
	}
	fields = append(fields, identity.FeatureField{Name: "sso.directory-finish-predecessor", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: g.Checkpoint[:]}},
		identity.FeatureField{Name: "sso.directory-finish-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: strconv.FormatUint(g.Version, 10)}})
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: p.registration().Operation, Fields: fields})
	return providerError(ctx, err)
}

// Select the retained payload for decryption before Work. The native
// contributor reselects and validates the same frontier under its row lock.
const directorySourcePassFinishInspectSQL = `SELECT source_pass_connection_version::text,source_pass_epoch::text,
 source_pass_valid_until,source_pass_phase,source_pass_terminal FROM sso_providers.directory_sync_generations
 WHERE ` + directorySourcePassKeySQL + ` AND source_pass_phase='inventory-exhausted' AND source_pass_cursor IS NULL`

func inspectDirectorySourcePassFinishFrontier(ctx context.Context, s *DirectoryGroupSyncService, key directorySourcePassGeneration) (directorySourcePassFrontier, error) {
	var f directorySourcePassFrontier
	var cv, epoch, phase string
	if err := s.pool.Raw().QueryRow(ctx, directorySourcePassFinishInspectSQL, key.arguments()...).Scan(&cv, &epoch, &f.validUntil, &phase, &f.terminal); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return directorySourcePassFrontier{}, sso.ErrDirectoryReconciliation
		}
		return directorySourcePassFrontier{}, providerError(ctx, err)
	}
	var err error
	if f.connectionVersion, err = strconv.ParseUint(cv, 10, 64); err != nil {
		return directorySourcePassFrontier{}, sso.ErrUnavailable
	}
	if f.epoch, err = strconv.ParseUint(epoch, 10, 64); err != nil {
		return directorySourcePassFrontier{}, sso.ErrUnavailable
	}
	f.phase = directorySourcePassPhase(phase)
	if !validDirectorySourcePassFrontier(f, s.scope.Clock.Now()) {
		return directorySourcePassFrontier{}, sso.ErrForbidden
	}
	return f, nil
}

func (s *DirectoryGroupSyncService) discloseDirectorySourcePassFinish(ctx context.Context, scope scim.Scope, binding identity.CommandBinding,
	receipt sso.Completion, failure error) (DirectorySourcePassFinishResult, error) {
	if failure != nil {
		return DirectorySourcePassFinishResult{}, providerError(ctx, failure)
	}
	if receipt.Binding != binding || receipt.Validate() != nil || receipt.Feature == nil ||
		receipt.Feature.Operation != identity.SSODirectorySyncSourcePassFinishOperation() {
		return DirectorySourcePassFinishResult{}, sso.ErrForbidden
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return DirectorySourcePassFinishResult{}, sso.ErrDirectoryReconciliation
	}
	stored, err := readDirectoryGeneration(ctx, s.pool, identity.CommandID(binding.RecordID), scope.TenantID, string(scope.OrganizationID), scope.ConnectionID)
	if err != nil {
		return DirectorySourcePassFinishResult{}, providerError(ctx, err)
	}
	g := stored.current
	if g.Provider != sso.ProviderID(scope.ProviderID) || g.Mode != DirectorySyncApply || g.State != DirectorySyncFinished || g.Version != receipt.Feature.AfterVersion {
		return DirectorySourcePassFinishResult{}, sso.ErrForbidden
	}
	if _, _, err := s.authorizeDirectorySourcePass(ctx, scope, binding); err != nil {
		return DirectorySourcePassFinishResult{}, err
	}
	return DirectorySourcePassFinishResult{Generation: g, Completion: receipt}, nil
}

func directorySourcePassPlan(registry *kernel.ContributorRegistry, b identity.CommandBinding, registration kernel.FeatureRegistration,
	lifecycle kernel.LifecyclePlan, occurredAt time.Time) (kernel.CommandPlan, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: occurredAt, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: directorySourcePassSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": directorySourcePassSubject, "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(lifecycle.AfterVersion, 10),
			"retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, directorySourcePassSubject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &registration, SubjectType: directorySourcePassSubject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}}, nil
}
