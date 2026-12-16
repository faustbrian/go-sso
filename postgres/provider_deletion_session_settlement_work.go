package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const providerDeletionSessionCheckpointProfile = "sso/provider-deletion-session-checkpoint/v1"
const providerDeletionSessionCacheCheckpointProfile = "sso/provider-deletion-session-cache-checkpoint/v1"
const providerDeletionSessionCheckpointSubject = "sso_provider_session_settlement"

// Only the settlement driver constructs this phase, after proving the exact
// bounded source prefix. The digest is part of the immutable request intent,
// not caller-supplied permission to skip sources or acknowledge the consumer.
type providerDeletionSessionCheckpointPhase struct {
	service    *ProviderService
	admission  providerAdmission
	provider   sso.ProviderID
	cascade    organization.CascadeID
	rawCascade []byte
	generation uint64
	source     ProviderDeletionSessionSource
	before     ProviderDeletionSessionSettlementProgress
	after      ProviderDeletionSessionSettlementProgress
	proof      [32]byte
	failed     identity.CommandID
	binding    identity.CommandBinding
	command    identity.Command
	cache      *providerDeletionSessionCacheCheckpointEvidence
	unresolved identity.CommandID
}

func (p *providerDeletionSessionCheckpointPhase) Descriptor() kernel.ContributorDescriptor {
	if p.cache != nil {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-session-cache-checkpoint", Version: 1}
	}
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-session-checkpoint", Version: 1}
}

func (p *providerDeletionSessionCheckpointPhase) operation() identity.FeatureOperation {
	if p.cache != nil {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.session-cache-checkpoint",
			SchemaID: "sso-provider-deletion-session-cache-checkpoint-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	}
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.session-checkpoint",
		SchemaID: "sso-provider-deletion-session-checkpoint-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (p *providerDeletionSessionCheckpointPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

func (p *providerDeletionSessionCheckpointPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}

func (p *providerDeletionSessionCheckpointPhase) transition() kernel.LifecyclePlan {
	if p.cache != nil {
		return kernel.LifecyclePlan{EventType: "sso.provider_session_cache.progressed.v1",
			BeforeVersion: p.before.Revision, AfterVersion: p.after.Revision}
	}
	return kernel.LifecyclePlan{EventType: "sso.provider_session_settlement.progressed.v1",
		BeforeVersion: p.before.Revision, AfterVersion: p.after.Revision}
}

func (p *providerDeletionSessionCheckpointPhase) recordID() string {
	suffix := "-sp"
	if p.cache != nil {
		suffix = "-cache"
	} else if p.source == ProviderDeletionSessionIDP {
		suffix = "-idp"
	}
	return string(p.cascade) + suffix
}

func (p *providerDeletionSessionCheckpointPhase) scopeFields() []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.service.updateOrganization}},
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.provider)}},
		{Name: "provider.cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.cascade)}},
		{Name: "provider.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.generation}},
		{Name: "provider.source", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(p.source)}},
	}
}

func (p *providerDeletionSessionCheckpointPhase) prefixFields() []identity.FeatureField {
	fields := append(p.scopeFields(), []identity.FeatureField{
		{Name: "checkpoint.before-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.before.Revision}},
		{Name: "checkpoint.before-count", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.before.SettledCount}},
		{Name: "checkpoint.before-after", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.before.After)}},
		{Name: "checkpoint.before-exhausted", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: p.before.Exhausted}},
		{Name: "checkpoint.after-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.after.Revision}},
		{Name: "checkpoint.after-count", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.after.SettledCount}},
		{Name: "checkpoint.after-after", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.after.After)}},
		{Name: "checkpoint.after-exhausted", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: p.after.Exhausted}},
		{Name: "checkpoint.prefix-sha256", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.proof[:]}},
	}...)
	if p.cache != nil {
		fields = append(fields, p.cacheFields()...)
		fields = append(fields, identity.FeatureField{Name: "cache.unresolved", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.unresolved)}})
	}
	return fields
}

func (p *providerDeletionSessionCheckpointPhase) cacheFields() []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "cache.projection", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.cache.projection[:]}},
		{Name: "cache.session-ack", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.cache.sessionAck[:]}},
	}
}

func (p *providerDeletionSessionCheckpointPhase) profile() string {
	if p.cache != nil {
		return providerDeletionSessionCacheCheckpointProfile
	}
	return providerDeletionSessionCheckpointProfile
}

func (p *providerDeletionSessionCheckpointPhase) fields() []identity.FeatureField {
	fields := p.prefixFields()
	if p.failed != "" {
		fields = append(fields, identity.FeatureField{Name: "checkpoint.failed-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.failed)}})
	}
	return fields
}

func (p *providerDeletionSessionCheckpointPhase) intent() (identity.IdempotencyKey, identity.RequestIntent, error) {
	// Original source settlement selects one attempt for the old revision.
	// Cache actions can safely repeat when a caller loses the whole reply (and
	// with it the command ID). A newly confirmed cache prefix can reserve a
	// distinct attempt, but the same old revision can commit only once.
	wire, err := json.Marshal([7]string{p.service.updateOrganization, string(p.provider), string(p.cascade),
		strconv.FormatUint(p.generation, 10), strconv.FormatUint(uint64(p.source), 10), strconv.FormatUint(p.before.Revision, 10), string(p.failed)})
	if err != nil {
		return identity.IdempotencyKey{}, identity.RequestIntent{}, err
	}
	keyWire := append([]byte(p.profile()+"\x00"), wire...)
	if p.cache != nil {
		attempt, err := p.marshalCacheCheckpointAttempt()
		if err != nil {
			return identity.IdempotencyKey{}, identity.RequestIntent{}, err
		}
		keyWire = append(keyWire, 0)
		keyWire = append(keyWire, p.cache.projection[:]...)
		keyWire = append(keyWire, p.cache.sessionAck[:]...)
		keyWire = append(keyWire, attempt...)
		clear(attempt)
	}
	digest := sha256.Sum256(keyWire)
	key, err := identity.NewIdempotencyKey([]byte(base64.RawURLEncoding.EncodeToString(digest[:])))
	if err != nil {
		return identity.IdempotencyKey{}, identity.RequestIntent{}, err
	}
	intent, err := identity.NewRequestIntent(p.fields())
	return key, intent, err
}

func (p *providerDeletionSessionCheckpointPhase) requestScope(actor identity.UserID) kernel.RequestKeyScope {
	return kernel.RequestKeyScope{TenantID: p.service.authentication.TenantID, ActorID: identity.ActorID(actor),
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: p.operation().OperationID}
}

func (p *providerDeletionSessionCheckpointPhase) commandBinding(scope kernel.RequestKeyScope, id identity.CommandID) identity.CommandBinding {
	op := p.operation()
	return identity.CommandBinding{CommandID: id, TenantID: scope.TenantID, UserID: identity.UserID(scope.ActorID), ActorID: scope.ActorID,
		ActorKind: scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: p.recordID(), CorrelationID: string(id), PolicyID: p.service.config.PolicyID, PolicyVersion: p.service.config.PolicyVersion}
}

func (p *providerDeletionSessionCheckpointPhase) requestContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	actor, err := p.admission.session.Session.Bindings()
	if err != nil || b.Namespace != p.service.config.RequestKeys.Namespace || b.Scope != p.requestScope(actor.UserID) ||
		b.Feature != p.registration() || b.PolicyVersion != p.service.config.PolicyVersion ||
		b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, sso.ErrForbidden
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, sso.ErrForbidden
	}
	target := p.prefixFields()
	if p.cache != nil {
		// The original persisted native intent still binds every prefix field.
		// The envelope must be openable by the exact owner before it knows
		// which partial prefix was confirmed and may now need recovery.
		target = append(p.scopeFields(), p.cacheFields()...)
	}
	wire, err := json.Marshal(struct {
		Namespace string
		Scope     kernel.RequestKeyScope
		Admission kernel.RequestKeyAdmission
		Feature   kernel.FeatureRegistration
		Policy    uint64
		PolicyID  string
		Intent    [32]byte
		Target    []identity.FeatureField
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, p.service.config.PolicyID, b.IntentDigest, target})
	if err != nil {
		return envelope.Context{}, err
	}
	digest := sha256.Sum256(wire)
	return envelope.NewContext(map[string]string{"owner": p.profile(), "binding": hex.EncodeToString(digest[:])})
}

func (p *providerDeletionSessionCheckpointPhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	_, expected, err := p.intent()
	if err != nil {
		return nil, err
	}
	got, ok := intent.Fields()
	want, _ := expected.Fields()
	if !ok || !reflect.DeepEqual(got, want) {
		return nil, sso.ErrForbidden
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return nil, err
	}
	// The authenticated prefix is common to exact retries. Retain the
	// particular failed-precursor ID in the sealed intent; the kernel's
	// authoritative intent digest also binds it as a command field.
	plain := []byte(p.profile() + "\x00" + string(p.failed))
	if p.cache != nil {
		plain, err = p.marshalCacheCheckpointAttempt()
		if err != nil {
			return nil, err
		}
	}
	defer clear(plain)
	sealed, err := p.service.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{
		Plaintext: plain, KeyReference: p.service.config.KeyReference, Context: aad})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return sealed.MarshalBinary()
}

func (p *providerDeletionSessionCheckpointPhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	bound, failed, err := p.openCheckpointRequestKey(ctx, b, wire)
	if err != nil || failed != p.failed {
		return identity.CommandBinding{}, sso.ErrForbidden
	}
	return bound, nil
}

func (p *providerDeletionSessionCheckpointPhase) openCheckpointRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, identity.CommandID, error) {
	var zero identity.CommandBinding
	if p.cache != nil {
		attempt, err := p.openCacheCheckpointAttempt(ctx, b, wire)
		if err != nil || attempt.Before != p.before || attempt.After != p.after || attempt.Proof != p.proof || attempt.Unresolved != p.unresolved {
			return zero, "", sso.ErrForbidden
		}
		return p.commandBinding(b.Scope, b.Admission.CommandID), attempt.Failed, nil
	}
	aad, err := p.requestContext(b)
	header := p.profile() + "\x00"
	if err != nil || len(wire) == 0 || len(wire) > len(header)+22+providerEnvelopeOverheadMaximumBytes {
		return zero, "", sso.ErrForbidden
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return zero, "", sso.ErrForbidden
	}
	plain, err := p.service.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || !bytes.HasPrefix(plain, []byte(header)) || len(plain) != len(header) && len(plain) != len(header)+22 {
		return zero, "", sso.ErrForbidden
	}
	failed := identity.CommandID(plain[len(header):])
	if failed != "" {
		if _, err := identity.ParseCommandID(string(failed)); err != nil || failed == b.Admission.CommandID {
			return zero, "", sso.ErrForbidden
		}
	}
	return p.commandBinding(b.Scope, b.Admission.CommandID), failed, nil
}

func (p *providerDeletionSessionCheckpointPhase) validTransition() bool {
	if p.cache == nil && p.source.index() == "" || p.generation == 0 || p.proof == ([32]byte{}) || p.before.Exhausted ||
		p.before.Revision >= math.MaxInt64 || p.after.Revision != p.before.Revision+1 ||
		p.after.SettledCount > math.MaxInt64 || p.after.SettledCount < p.before.SettledCount {
		return false
	}
	if p.cache != nil && (p.source != 0 || p.cache.projection == ([32]byte{}) || p.cache.sessionAck == ([32]byte{}) ||
		p.after.SettledCount-p.before.SettledCount > 64 || !p.validCacheUnresolved()) {
		return false
	}
	if p.before.Revision == 0 && p.before != (ProviderDeletionSessionSettlementProgress{}) {
		return false
	}
	if p.after.After == "" {
		return p.after.Exhausted && p.after.SettledCount == 0 && p.before.After == ""
	}
	if _, err := identity.ParseCommandID(string(p.after.After)); err != nil {
		return false
	}
	if p.after.SettledCount == p.before.SettledCount {
		return p.after.Exhausted && p.after.After == p.before.After
	}
	if p.before.After == "" {
		return true
	}
	if p.source == ProviderDeletionSessionSP {
		return p.after.After > p.before.After
	}
	before, err := base64.RawURLEncoding.Strict().DecodeString(string(p.before.After))
	if err != nil || len(before) != 16 {
		return false
	}
	after, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.after.After))
	return bytes.Compare(after, before) > 0
}

func (p *providerDeletionSessionCheckpointPhase) execute(ctx context.Context) (identity.CommandResult, error) {
	var zero identity.CommandResult
	if !p.validTransition() {
		return zero, sso.ErrInvalidInput
	}
	s := p.service
	actor, err := p.admission.session.Session.Bindings()
	if err != nil {
		return zero, sso.ErrForbidden
	}
	coordinator, registry, err := p.coordinator()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	key, intent, err := p.intent()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	op := p.operation()
	reader := s.kernelDecisionFor(actor.UserID, "identity.user", string(actor.UserID), op.OperationID)
	if p.failed != "" {
		prior := p.commandBinding(p.requestScope(actor.UserID), p.failed)
		query := providerRecovery(prior)
		// The coordinator grants custody only to the exact registered owner.
		// Open that custody against the original attempt, not the successor.
		prepared, wire, err := coordinator.QueryRequestPreparation(ctx, query, reader, p.registration(), p)
		defer clear(wire)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		bound, _, err := p.openCheckpointRequestKey(ctx, prepared, wire)
		if err != nil || bound != prior {
			return zero, sso.ErrForbidden
		}
		state, err := coordinator.QueryCommand(ctx, query, reader)
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		if state.Validate() != nil || state.Binding != prior || state.Feature == nil || *state.Feature != op || state.Outcome != identity.CommitOutcomeNotCommitted {
			if err != nil {
				return zero, providerError(ctx, err)
			}
			return zero, sso.ErrConflict
		}
	}
	caller := s.kernelDecisionFor(actor.UserID, "identity.request-admission", op.OperationID, op.OperationID)
	selected, wire, err := coordinator.ResolvePreparedRequestKey(ctx, p.requestScope(actor.UserID), key, intent, caller, p.registration(), p)
	defer clear(wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	p.binding, err = p.RestoreRequestKey(ctx, selected, wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	query := providerRecovery(p.binding)
	observation, observeErr := coordinator.ObserveCommandAdmission(ctx, query, reader)
	var result identity.CommandResult
	if !observation.Absent {
		if observation.Validate() != nil {
			if observeErr == nil {
				observeErr = identity.UnavailableError{}
			}
			return zero, providerError(ctx, observeErr)
		}
		result, err = coordinator.RecoverFeatureCommand(ctx, query, reader)
	} else {
		if observeErr != nil {
			return zero, providerError(ctx, observeErr)
		}
		fields, fieldsErr := sessionpg.OriginalSessionFields(p.admission.session.Session)
		if fieldsErr != nil {
			return zero, providerError(ctx, fieldsErr)
		}
		p.command, err = identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op,
			Fields: append(p.fields(), fields...)}, s.authentication.Bearer)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		plan, planErr := p.plan(registry)
		if planErr != nil {
			return zero, providerError(ctx, planErr)
		}
		result, _, err = executeProviderFeatureCommand(ctx, coordinator, p.binding, p.command, plan)
	}
	matches := result.Validate() == nil && result.Binding == p.binding && result.Feature != nil && result.Feature.Operation == op
	if matches && result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if matches && result.Outcome == identity.CommitOutcomeNotCommitted && ctx.Err() == nil {
		return result, identity.NotCommittedError{CommandID: p.binding.CommandID}
	}
	if err != nil {
		return result, providerError(ctx, err)
	}
	if !matches || result.Outcome != identity.CommitOutcomeCommitted || result.Feature.BeforeVersion != p.before.Revision ||
		result.Feature.AfterVersion != p.after.Revision {
		return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

func (p *providerDeletionSessionCheckpointPhase) coordinator() (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	s := p.service
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, auditing, lifecycle, p})
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	return c, registry, err
}

func (p *providerDeletionSessionCheckpointPhase) plan(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	b, registration, transition := p.binding, p.registration(), p.transition()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: p.admission.verified, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: providerDeletionSessionCheckpointSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": providerDeletionSessionCheckpointSubject,
			"aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(transition.BeforeVersion, 10),
			"aggregate.after_version": strconv.FormatUint(transition.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, providerDeletionSessionCheckpointSubject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &registration, SubjectType: providerDeletionSessionCheckpointSubject,
		Lifecycle: &transition, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest,
			RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}}, nil
}

func (p *providerDeletionSessionCheckpointPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	f, ok := c.Feature()
	if !ok || c != p.command || f.Binding != p.binding || f.Operation != p.operation() || !p.validTransition() ||
		plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != providerDeletionSessionCheckpointSubject ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.transition() || len(plan.Audits) != 1 || plan.Audits[0].EventType != p.binding.OperationID ||
		!plan.Audits[0].Required || plan.Audits[0].RetentionClass != "protected" || plan.Capability != nil || plan.CapabilityIssuance != nil ||
		plan.CommandCounters != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.OTP != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerDeletionSessionCheckpointPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, registration, transition, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || registration != p.registration() || transition != p.transition() {
		return identity.ForbiddenError{}
	}
	return requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, b, true)
}

const createProviderDeletionSessionCheckpointSQL = `INSERT INTO sso_providers.provider_deletion_session_progress
 (cascade_id,generation,stream,revision,after_source,settled_count,exhausted,last_command_id)
 VALUES($1,$2::numeric,$3,1,$4,$5,$6,$7) ON CONFLICT DO NOTHING`

const updateProviderDeletionSessionCheckpointSQL = `UPDATE sso_providers.provider_deletion_session_progress
 SET revision=$4,after_source=$5,settled_count=$6,exhausted=$7,last_command_id=$8
 WHERE cascade_id=$1 AND generation=$2::numeric AND stream=$3
 AND revision=$9 AND after_source=$10 AND settled_count=$11 AND NOT exhausted`

func (p *providerDeletionSessionCheckpointPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.cache != nil {
		return p.applyCacheCheckpoint(ctx, w)
	}
	contract := p.service.deletion.ConsumerContracts["identity/session"]
	rows, err := w.Query(ctx, providerDeletionSessionInventoryScopeSQL+" FOR SHARE OF p,c,u",
		string(p.binding.TenantID), p.service.updateOrganization, string(p.provider), p.rawCascade, strconv.FormatUint(p.generation, 10),
		providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:], p.source.index())
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	var protocol string
	var indexReady bool
	if err := rows.Scan(&protocol, &indexReady); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if rows.Next() || rows.Err() != nil || !indexReady || providerDeletionInventoryPurpose(p.source, protocol) == "" {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	rows.Close()
	rawCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(rawCommand) != 16 {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	n, err := checkpointBigints(p.after.Revision, p.after.SettledCount, p.before.Revision, p.before.SettledCount)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	var count int64
	if p.before.Revision == 0 {
		count, err = w.Exec(ctx, createProviderDeletionSessionCheckpointSQL, p.rawCascade, strconv.FormatUint(p.generation, 10),
			int16(p.source), string(p.after.After), n[1], p.after.Exhausted, rawCommand)
	} else {
		count, err = w.Exec(ctx, updateProviderDeletionSessionCheckpointSQL, p.rawCascade, strconv.FormatUint(p.generation, 10),
			int16(p.source), n[0], string(p.after.After), n[1], p.after.Exhausted, rawCommand,
			n[2], string(p.before.After), n[3])
	}
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: p.before.Revision, AfterVersion: p.after.Revision}, nil
}

const readProviderDeletionSessionCheckpointRecoverySQL = `SELECT revision,after_source,settled_count,exhausted,last_command_id
 FROM sso_providers.provider_deletion_session_progress
 WHERE cascade_id=$1 AND generation=$2::numeric AND stream=$3 FOR SHARE`

func (p *providerDeletionSessionCheckpointPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, registration, transition, err := w.FeatureScope(p)
	if err != nil || b != p.binding || registration != p.registration() || transition != p.transition() || !p.validTransition() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if p.cache != nil {
		return p.recoverCacheCheckpoint(ctx, w)
	}
	rows, err := w.Query(ctx, readProviderDeletionSessionCheckpointRecoverySQL, p.rawCascade, strconv.FormatUint(p.generation, 10), int16(p.source))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	current := ProviderDeletionSessionSettlementProgress{}
	var last []byte
	present := rows.Next()
	if present {
		var revision, count int64
		var after string
		if err := rows.Scan(&revision, &after, &count, &current.Exhausted, &last); err != nil {
			return kernel.RecoveryUnknown, err
		}
		if revision <= 0 || count < 0 || len(last) != 16 {
			return kernel.RecoveryUnknown, identity.UnavailableError{}
		}
		current.Revision, current.SettledCount, current.After = uint64(revision), uint64(count), identity.CommandID(after)
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	rows.Close()
	rawCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(rawCommand) != 16 {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if present && current == p.after && bytes.Equal(last, rawCommand) {
		return kernel.RecoveryCommitted, nil
	}
	if current != p.before || present && bytes.Equal(last, rawCommand) || !present && p.before.Revision != 0 {
		return kernel.RecoveryUnknown, nil
	}
	// RecoveryWork is invoked only after the coordinator has locked the
	// original claim/journal and proved its lease expired. Its takeover has
	// already renewed that lease (identity/postgres/recovery.go); querying an
	// expired lease here would incorrectly deny every legitimate recovery.
	// Together, that native pending journal and the unchanged checkpoint prove
	// this atomic Work did not commit. An overtaken checkpoint cannot prove it.
	return kernel.RecoveryNotCommitted, nil
}

// checkpointBigints converts checkpoint revisions and settled counts for the
// bigint columns that store them. A value above math.MaxInt64 cannot be stored
// and fails closed instead of wrapping negative.
func checkpointBigints(values ...uint64) ([]int64, error) {
	out := make([]int64, len(values))
	for i, v := range values {
		if v > math.MaxInt64 {
			return nil, identity.UnavailableError{}
		}
		out[i] = int64(v)
	}
	return out, nil
}
