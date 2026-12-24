package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/jackc/pgx/v5"
)

// providerDeletionErasureTarget names what one deletion erasure command
// removes: the provider's token sets, or its installed credential.
type providerDeletionErasureTarget struct {
	profile, contract, operation, schema, subject, event string
}

var (
	providerDeletionTokenTarget = providerDeletionErasureTarget{
		profile: "sso/provider-deletion-token-erasure/v1", contract: "sso.provider-deletion-token-erasure",
		operation: "identity.sso.provider-deletion.erase-tokens", schema: "sso-provider-deletion-token-erasure-v1",
		subject: "sso_provider_token_custody", event: "sso.provider_token_custody.erased.v1"}
	providerDeletionCredentialTarget = providerDeletionErasureTarget{
		profile: "sso/provider-deletion-credential-erasure/v1", contract: "sso.provider-deletion-credential-erasure",
		operation: "identity.sso.provider-deletion.erase-credential", schema: "sso-provider-deletion-credential-erasure-v1",
		subject: "sso_provider_credential_custody", event: "sso.provider_credential_custody.erased.v1"}
)

// eraseDeletedProviderCredentialSQL removes the installed credential envelope
// of the locked provider; its rotation history in credential_effects stays.
const eraseDeletedProviderCredentialSQL = `DELETE FROM sso_providers.credentials
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`

// ProviderDeletionTokenErasure reports one deleted provider's token erasure.
// Held means the cascade or provider is under a legal hold, so no command
// ran and nothing was erased. Otherwise Completion is the committed native
// command whose audit names the administrator who triggered it.
type ProviderDeletionTokenErasure struct {
	Held       bool
	Completion identity.CommandResult
}

// Lock the provider tombstone and its exact pending cascade, so a concurrent
// hold change waits; then read both holds.
// The second column marks the never-enabled OIDC retirement profile, whose
// credential only RetireProviderOIDCCredential may erase: erasing it here
// would permanently block that provider's never-enabled acknowledgement.
const lockDeletedProviderTokenScopeSQL = `SELECT c.legal_hold OR p.deletion_legal_hold,
 COALESCE(` + providerNeverEnabledOIDCRetirementProfileSQL + `,false)
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.deletion_cascade_id=$4
 AND c.generation=$5::numeric AND c.state='pending' AND NOT p.enabled`

// EraseDeletedProviderTokens crypto-erases every retained OIDC and OAuth 2.0
// token set of a provider whose deletion is admitted (reason
// provider-deleted, the cascade as source), keeping each row's linkage, in one
// native command with a required audit that names the administrator. It
// requires current provider-delete authority and that exact pending cascade,
// runs nothing under a legal hold, and recovers the original command on
// repeat. Repeat-recovery is per administrator: the canonical request key is
// scoped to the admitted actor, so another administrator starts their own
// command. Failed names only an exact earlier command of this administrator
// that the journal proves NotCommitted (for example a hold that landed before
// commit); the successor then runs once. It does not acknowledge the SSO
// deletion consumer or call the provider. Install
// ProviderTokenErasureMigrationSource first.
func (s *ProviderService) EraseDeletedProviderTokens(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID, generation uint64, failed identity.CommandID) (ProviderDeletionTokenErasure, error) {
	return s.eraseDeletedProvider(ctx, providerDeletionTokenTarget, provider, cascade, generation, failed)
}

// EraseDeletedProviderCredential erases the installed credential (OIDC or
// OAuth 2.0 client secret, or SAML SP signing key) of a provider whose
// deletion is admitted, of any protocol, version or credential generation,
// in one native audited command naming the administrator. The rotation
// history stays. A never-enabled OIDC provider is refused: its initial
// credential belongs to RetireProviderOIDCCredential and the never-enabled
// acknowledgement. Authority, cascade, legal hold, Failed successor and
// per-administrator repeat-recovery rules are those of
// EraseDeletedProviderTokens. Without an installed credential it commits
// and changes nothing.
func (s *ProviderService) EraseDeletedProviderCredential(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID, generation uint64, failed identity.CommandID) (ProviderDeletionTokenErasure, error) {
	return s.eraseDeletedProvider(ctx, providerDeletionCredentialTarget, provider, cascade, generation, failed)
}

func (s *ProviderService) eraseDeletedProvider(ctx context.Context, target providerDeletionErasureTarget, provider sso.ProviderID, cascade organization.CascadeID, generation uint64, failed identity.CommandID) (ProviderDeletionTokenErasure, error) {
	var zero ProviderDeletionTokenErasure
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, failed)
	if err != nil {
		return zero, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	if err != nil || len(raw) != 16 {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	p := &providerTokenErasurePhase{service: s, target: target, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: parsed, Generation: generation}}
	var held, neverEnabledOIDC bool
	err = s.pool.Raw().QueryRow(ctx, lockDeletedProviderTokenScopeSQL, p.args()...).Scan(&held, &neverEnabledOIDC)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, storeError(ctx, err)
	}
	if neverEnabledOIDC && target == providerDeletionCredentialTarget {
		return zero, sso.ErrForbidden
	}
	if held {
		return ProviderDeletionTokenErasure{Held: true}, nil
	}
	result, err := p.execute(ctx)
	if err != nil {
		return ProviderDeletionTokenErasure{Completion: result}, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return ProviderDeletionTokenErasure{Completion: result}, nil
}

type providerTokenErasurePhase struct {
	service *ProviderService
	target  providerDeletionErasureTarget
	// credentialErasure is the committed erase-credential command the sso
	// acknowledgement records; empty for the erasure targets.
	credentialErasure identity.CommandID
	admission         providerAdmission
	raw               []byte
	failed            identity.CommandID
	scope             sessionpg.SSOProviderDeletionAcknowledgementScope
	binding           identity.CommandBinding
	command           identity.Command
}

func (p *providerTokenErasurePhase) args() []any {
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw, strconv.FormatUint(p.scope.Generation, 10)}
}

func (p *providerTokenErasurePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: p.target.contract, Version: 1}
}
func (p *providerTokenErasurePhase) operation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: p.target.operation,
		SchemaID: p.target.schema, SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
}
func (p *providerTokenErasurePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}
func (p *providerTokenErasurePhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}
func (p *providerTokenErasurePhase) transition() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: p.target.event, AfterVersion: 1}
}
func (p *providerTokenErasurePhase) subjectType() string { return p.target.subject }

func (p *providerTokenErasurePhase) baseFields() []identity.FeatureField {
	fields := p.scope.Fields()
	if p.target == providerDeletionSSOAckTarget {
		fields = append(fields, identity.FeatureField{Name: "sso-ack.credential-erasure", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.credentialErasure)}})
	}
	return fields
}

func (p *providerTokenErasurePhase) fields() []identity.FeatureField {
	fields := p.baseFields()
	if p.failed != "" {
		fields = append(fields, identity.FeatureField{Name: "token-erasure.failed-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.failed)}})
	}
	return fields
}
func (p *providerTokenErasurePhase) requestScope(actor identity.UserID) kernel.RequestKeyScope {
	return kernel.RequestKeyScope{TenantID: p.service.authentication.TenantID, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: p.operation().OperationID}
}
func (p *providerTokenErasurePhase) commandBinding(scope kernel.RequestKeyScope, id identity.CommandID) identity.CommandBinding {
	op := p.operation()
	return identity.CommandBinding{CommandID: id, TenantID: scope.TenantID, UserID: identity.UserID(scope.ActorID), ActorID: scope.ActorID, ActorKind: scope.ActorKind,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: p.scope.ProviderID, CorrelationID: string(id),
		PolicyID: p.service.config.PolicyID, PolicyVersion: p.service.config.PolicyVersion}
}

func (p *providerTokenErasurePhase) requestContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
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
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, p.service.config.PolicyID, b.IntentDigest, p.baseFields()})
	if err != nil {
		return envelope.Context{}, sso.ErrUnavailable
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"owner": p.target.profile, "binding": hex.EncodeToString(digest[:])})
}

// PrepareRequestKey seals the canonical scope for the original command.
func (p *providerTokenErasurePhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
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
	sealed, err := p.service.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: []byte(p.target.profile + "\x00" + string(p.failed)), KeyReference: p.service.config.KeyReference, Context: aad})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return sealed.MarshalBinary()
}

func (p *providerTokenErasurePhase) openRequest(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandID, error) {
	aad, err := p.requestContext(b)
	header := p.target.profile + "\x00"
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

// RestoreRequestKey authenticates the sealed canonical scope and successor.
func (p *providerTokenErasurePhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	failed, err := p.openRequest(ctx, b, wire)
	if err != nil || failed != p.failed {
		return identity.CommandBinding{}, sso.ErrForbidden
	}
	return p.commandBinding(b.Scope, b.Admission.CommandID), nil
}

// validatePredecessor admits Failed only when the journal proves that exact
// earlier command of this administrator NotCommitted.
func (p *providerTokenErasurePhase) validatePredecessor(ctx context.Context, c *kernel.Coordinator, scope kernel.RequestKeyScope, reader authorization.DecisionContext) error {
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

func (p *providerTokenErasurePhase) execute(ctx context.Context) (identity.CommandResult, error) {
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
	op := p.operation()
	reader := s.kernelDecisionFor(actor.UserID, "identity.user", string(actor.UserID), op.OperationID)
	scope := p.requestScope(actor.UserID)
	if err := p.validatePredecessor(ctx, c, scope, reader); err != nil {
		return zero, err
	}
	intent, err := identity.NewRequestIntent(p.fields())
	if err != nil {
		return zero, providerError(ctx, err)
	}
	selector := sha256.Sum256([]byte(p.target.profile + "\x00" + p.scope.OrganizationID + "\x00" + p.scope.ProviderID + "\x00" +
		string(p.scope.CascadeID) + "\x00" + strconv.FormatUint(p.scope.Generation, 10) + "\x00" + string(p.failed) + "\x00" + string(p.credentialErasure)))
	key, err := identity.NewIdempotencyKey([]byte(base64.RawURLEncoding.EncodeToString(selector[:])))
	if err != nil {
		return zero, providerError(ctx, err)
	}
	caller := s.kernelDecisionFor(actor.UserID, "identity.request-admission", op.OperationID, op.OperationID)
	selected, wire, err := c.ResolvePreparedRequestKey(ctx, scope, key, intent, caller, p.registration(), p)
	defer clear(wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if p.binding, err = p.RestoreRequestKey(ctx, selected, wire); err != nil {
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
		return result, identity.NotCommittedError{CommandID: p.binding.CommandID}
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

func (p *providerTokenErasurePhase) plan(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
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

func (p *providerTokenErasurePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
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

// CheckFeatureCommit re-establishes current admin authority and the exact
// pending, unheld cascade under lock at commit.
func (p *providerTokenErasurePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	binding, registration, transition, err := w.FeatureScope(p)
	if err != nil || c != p.command || binding != p.binding || registration != p.registration() || transition != p.transition() {
		return identity.ForbiddenError{}
	}
	if err := requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, binding, true); err != nil {
		return err
	}
	rows, err := w.Query(ctx, lockDeletedProviderTokenScopeSQL+` FOR UPDATE OF p FOR SHARE OF c`, p.args()...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var held, neverEnabledOIDC bool
	if err := rows.Scan(&held, &neverEnabledOIDC); err != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	if held || neverEnabledOIDC && p.target != providerDeletionTokenTarget {
		return identity.ForbiddenError{}
	}
	return nil
}

// ApplyFeature erases the target custody in the command's Work.
func (p *providerTokenErasurePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return zero, err
	}
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return zero, err
	}
	if p.target == providerDeletionSSOAckTarget {
		if err := p.applySSOAcknowledgement(ctx, w); err != nil {
			return zero, err
		}
	} else if p.target == providerDeletionCredentialTarget {
		if _, err := w.Exec(ctx, eraseDeletedProviderCredentialSQL, string(p.binding.TenantID), p.scope.OrganizationID, p.scope.ProviderID); err != nil {
			return zero, err
		}
	} else if _, err := eraseProviderTokenSets(ctx, w.Exec, providerTokenErasureProviderDelete, p.raw,
		providerTokenErasureScope{tenant: p.binding.TenantID, organization: p.scope.OrganizationID, provider: p.scope.ProviderID}); err != nil {
		return zero, err
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}

// RecoverParticipant leaves an unfinished journal unknown: the native journal,
// not a tombstone, attributes the erasure to this command.
func (p *providerTokenErasurePhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, registration, transition, err := w.FeatureScope(p)
	if err != nil || b != p.binding || registration != p.registration() || transition != p.transition() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	return kernel.RecoveryUnknown, nil
}

func sessionScopeFor(s *ProviderService, provider sso.ProviderID, cascade identity.CascadeID, generation uint64) sessionpg.SSOProviderDeletionAcknowledgementScope {
	return sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: cascade, Generation: generation}
}
