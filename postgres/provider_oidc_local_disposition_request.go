package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Dedicated profile; the existing never-enabled retirement's operation,
// request keys and contributor remain unchanged.
const oidcLocalDispositionProfile = "sso/provider-oidc-local-token-disposition/v1"

type oidcLocalDispositionPhase struct {
	service   *ProviderService
	login     *ProviderLoginService
	admission providerAdmission
	request   ProviderOIDCLocalDispositionRequest
	original  oidcLocalDispositionProof
	raw       []byte
	failed    identity.CommandID
	scope     sessionpg.SSOProviderDeletionAcknowledgementScope
	binding   identity.CommandBinding
	command   identity.Command
	applied   bool
}

func (p *oidcLocalDispositionPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-oidc-local-token-disposition", Version: 1}
}
func (p *oidcLocalDispositionPhase) operation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.erase-oidc-token-local",
		SchemaID: "sso-provider-oidc-local-token-disposition-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
}
func (p *oidcLocalDispositionPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}
func (p *oidcLocalDispositionPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}
func (p *oidcLocalDispositionPhase) transition() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "sso.oidc_token_custody.erased_local.v1", AfterVersion: 1}
}
func (p *oidcLocalDispositionPhase) profile() string     { return oidcLocalDispositionProfile }
func (p *oidcLocalDispositionPhase) subjectType() string { return "sso_oidc_local_token_custody" }

func (p *oidcLocalDispositionPhase) baseFields() []identity.FeatureField {
	fields := p.scope.Fields()
	for _, target := range []struct{ name, value string }{
		{"oidc-local.rotation", string(p.request.Rotation)}, {"oidc-local.enable", string(p.request.Enable)},
		{"oidc-local.disable", string(p.request.Disable)}, {"oidc-local.callback", string(p.request.Callback)},
		{"oidc-local.deletion", string(p.original.bindings[3].CommandID)},
		{"oidc-local.start", string(p.original.startBinding.CommandID)},
		{"oidc-local.original-event", p.original.event}, {"oidc-local.original-deadline", p.original.deadline.UTC().Format("2006-01-02T15:04:05.000000Z")},
	} {
		fields = append(fields, identity.FeatureField{Name: target.name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: target.value}})
	}
	fields = append(fields,
		identity.FeatureField{Name: "oidc-local.original-hold-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.original.originalHold}},
		identity.FeatureField{Name: "oidc-local.callback-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.original.callbackGeneration}},
		identity.FeatureField{Name: "oidc-local.ciphertext-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.original.digest[:]}},
	)
	bindingHash := sha256.Sum256(p.original.wire)
	fields = append(fields, identity.FeatureField{Name: "oidc-local.binding-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bindingHash[:]}})
	for i, digest := range p.original.journal {
		fields = append(fields, identity.FeatureField{Name: "oidc-local.journal-" + strconv.Itoa(i), Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}})
	}
	return fields
}
func (p *oidcLocalDispositionPhase) fields() []identity.FeatureField {
	fields := p.baseFields()
	if p.failed != "" {
		fields = append(fields, identity.FeatureField{Name: "oidc-local.failed-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.failed)}})
	}
	return fields
}
func (p *oidcLocalDispositionPhase) requestScope(actor identity.UserID) kernel.RequestKeyScope {
	return kernel.RequestKeyScope{TenantID: p.service.authentication.TenantID, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: p.operation().OperationID}
}
func (p *oidcLocalDispositionPhase) commandBinding(scope kernel.RequestKeyScope, id identity.CommandID) identity.CommandBinding {
	op := p.operation()
	return identity.CommandBinding{CommandID: id, TenantID: scope.TenantID, UserID: identity.UserID(scope.ActorID), ActorID: scope.ActorID, ActorKind: scope.ActorKind,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(p.request.Callback), CorrelationID: string(id),
		PolicyID: p.service.config.PolicyID, PolicyVersion: p.service.config.PolicyVersion}
}
func (p *oidcLocalDispositionPhase) requestContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	actor, err := p.admission.session.Session.Bindings()
	if err != nil || b.Namespace != p.service.config.RequestKeys.Namespace || b.Scope != p.requestScope(actor.UserID) ||
		b.Feature != p.registration() || b.PolicyVersion != p.service.config.PolicyVersion || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, sso.ErrForbidden
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, sso.ErrForbidden
	}
	frame, err := json.Marshal(struct {
		Namespace string
		Scope     kernel.RequestKeyScope
		Admission kernel.RequestKeyAdmission
		Feature   kernel.FeatureRegistration
		Policy    uint64
		PolicyID  string
		Intent    [32]byte
		Target    []identity.FeatureField
	}{
		b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, p.service.config.PolicyID, b.IntentDigest, p.baseFields()})
	if err != nil {
		return envelope.Context{}, sso.ErrUnavailable
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"owner": p.profile(), "binding": hex.EncodeToString(digest[:])})
}

func (p *oidcLocalDispositionPhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding,
	intent identity.RequestIntent,
) ([]byte, error) {
	want, err := identity.NewRequestIntent(p.fields())
	got, ok := intent.Fields()
	wantFields, _ := want.Fields()
	if err != nil || !ok || !reflect.DeepEqual(got, wantFields) {
		return nil, sso.ErrForbidden
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return nil, err
	}
	plain := []byte(p.profile() + "\x00" + string(p.failed))
	defer clear(plain)
	sealed, err := p.service.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{
		Plaintext: plain, KeyReference: p.service.config.KeyReference, Context: aad})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return sealed.MarshalBinary()
}

func (p *oidcLocalDispositionPhase) openRequest(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandID, error) {
	aad, err := p.requestContext(b)
	header := p.profile() + "\x00"
	if err != nil || len(wire) == 0 || len(wire) > len(header)+22+providerEnvelopeOverheadMaximumBytes {
		return "", sso.ErrForbidden
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return "", sso.ErrForbidden
	}
	plain, err := p.service.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || !bytes.HasPrefix(plain, []byte(header)) || len(plain) != len(header) && len(plain) != len(header)+22 {
		return "", sso.ErrForbidden
	}
	failed := identity.CommandID(plain[len(header):])
	if _, err := identity.ParseCommandID(string(failed)); failed != "" && (err != nil || failed == b.Admission.CommandID) {
		return "", sso.ErrForbidden
	}
	return failed, nil
}

func (p *oidcLocalDispositionPhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	failed, err := p.openRequest(ctx, b, wire)
	if err != nil || failed != p.failed {
		return identity.CommandBinding{}, sso.ErrForbidden
	}
	return p.commandBinding(b.Scope, b.Admission.CommandID), nil
}

func (p *oidcLocalDispositionPhase) validatePredecessor(ctx context.Context, c *kernel.Coordinator, scope kernel.RequestKeyScope,
	reader authorization.DecisionContext,
) error {
	if p.failed == "" {
		return nil
	}
	prior := p.commandBinding(scope, p.failed)
	query := providerRecovery(prior)
	prepared, wire, err := c.QueryRequestPreparation(ctx, query, reader, p.registration(), p)
	defer clear(wire)
	if err != nil {
		return providerError(ctx, err)
	}
	if _, err := p.openRequest(ctx, prepared, wire); err != nil || p.commandBinding(prepared.Scope, prepared.Admission.CommandID) != prior {
		return sso.ErrForbidden
	}
	state, err := c.QueryCommand(ctx, query, reader)
	op := p.registration().Operation
	if state.Validate() != nil || state.Binding != prior || state.Feature == nil || *state.Feature != op || state.Outcome != identity.CommitOutcomeNotCommitted {
		if err != nil {
			return providerError(ctx, err)
		}
		return sso.ErrConflict
	}
	return nil
}

func (p *oidcLocalDispositionPhase) execute(ctx context.Context) (identity.CommandResult, error) {
	var zero identity.CommandResult
	s := p.service
	actor, err := p.admission.session.Session.Bindings()
	if err != nil {
		return zero, sso.ErrForbidden
	}
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return zero, providerError(ctx, err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, auditing, lifecycle, p})
	if err != nil {
		return zero, providerError(ctx, err)
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	op := p.registration().Operation
	reader := s.kernelDecisionFor(actor.UserID, "identity.user", string(actor.UserID), op.OperationID)
	scope := p.requestScope(actor.UserID)
	if err := p.validatePredecessor(ctx, c, scope, reader); err != nil {
		return zero, err
	}
	intent, err := identity.NewRequestIntent(p.fields())
	if err != nil {
		return zero, providerError(ctx, err)
	}
	selector := []byte(p.profile() + "\x00" + string(p.scope.CascadeID) + "\x00" +
		strconv.FormatUint(p.scope.Generation, 10) + "\x00" + string(p.failed))
	for _, target := range []string{p.scope.OrganizationID, p.scope.ProviderID, string(p.request.Callback), string(p.request.Rotation), string(p.request.Enable), string(p.request.Disable)} {
		selector = append(append(selector, 0), target...)
	}
	digest := sha256.Sum256(selector)
	key, err := identity.NewIdempotencyKey([]byte(base64.RawURLEncoding.EncodeToString(digest[:])))
	if err != nil {
		return zero, providerError(ctx, err)
	}
	caller := s.kernelDecisionFor(actor.UserID, "identity.request-admission", op.OperationID, op.OperationID)
	var selected kernel.RequestKeyPreparationBinding
	var wire []byte
	selected, wire, err = c.ResolvePreparedRequestKey(ctx, scope, key, intent, caller, p.registration(), p)
	defer clear(wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	p.binding, err = p.RestoreRequestKey(ctx, selected, wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	query := providerRecovery(p.binding)
	observation, observeErr := c.ObserveCommandAdmission(ctx, query, reader)
	var result identity.CommandResult
	if observation.Absent {
		if observeErr != nil {
			return zero, providerError(ctx, observeErr)
		}
		original, err := sessionpg.OriginalSessionFields(p.admission.session.Session)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		p.command, err = identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op,
			Fields: append(p.fields(), original...)}, s.authentication.Bearer)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		plan, err := p.plan(registry)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		result, _, err = executeProviderFeatureCommand(ctx, c, p.binding, p.command, plan)
		if err != nil {
			observeErr = err
		}
	} else {
		if observation.Validate() != nil {
			if observeErr == nil {
				observeErr = identity.UnavailableError{}
			}
			return zero, providerError(ctx, observeErr)
		}
		result, observeErr = c.RecoverFeatureCommand(ctx, query, reader)
	}
	matches := result.Validate() == nil && result.Binding == p.binding && result.Feature != nil && result.Feature.Operation == op
	if matches && result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if matches && result.Outcome == identity.CommitOutcomeNotCommitted && ctx.Err() == nil {
		notCommitted := identity.NotCommittedError{CommandID: p.binding.CommandID}
		return result, notCommitted
	}
	if observeErr != nil {
		return result, providerError(ctx, observeErr)
	}
	transition := p.transition()
	if !matches || result.Outcome != identity.CommitOutcomeCommitted || result.Feature.BeforeVersion != transition.BeforeVersion ||
		result.Feature.AfterVersion != transition.AfterVersion {
		return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, nil
}

func (p *oidcLocalDispositionPhase) plan(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	b, registration, transition := p.binding, p.registration(), p.transition()
	subject := p.subjectType()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: p.admission.verified, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: subject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject,
			"aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(transition.BeforeVersion, 10),
			"aggregate.after_version": strconv.FormatUint(transition.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, subject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &registration, SubjectType: subject,
		Lifecycle: &transition, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest,
			RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}}, nil
}

func (p *oidcLocalDispositionPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	f, ok := c.Feature()
	if !ok || c != p.command || f.Binding != p.binding || f.Operation != p.registration().Operation ||
		plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != p.subjectType() ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.transition() || len(plan.Audits) != 1 ||
		plan.Audits[0].EventType != p.binding.OperationID || !plan.Audits[0].Required || plan.Audits[0].RetentionClass != "protected" ||
		plan.Capability != nil || plan.CapabilityIssuance != nil || plan.CommandCounters != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.OTP != nil {
		return identity.ForbiddenError{}
	}
	return nil
}
