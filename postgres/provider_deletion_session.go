package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// ApplyProviderDeletionSession durably revokes one original enterprise session
// for the exact committed provider-deletion generation. The caller must have
// current deletion authority. The original issuance determines the user and
// session; no target bearer, user selector or provider call is accepted. A
// legal hold retains records while still allowing authority revocation. This
// bounded operation never acknowledges the complete session consumer.
func (s *ProviderService) ApplyProviderDeletionSession(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	generation uint64, issuance identity.CommandID,
) (identity.CommandResult, error) {
	return s.applyProviderDeletionSession(ctx, provider, cascade, generation, issuance, "")
}

// RetryProviderDeletionSession admits one exact successor for a proved
// NotCommitted session revocation in the same provider generation. The
// original operator and issuance still have to match. An already committed,
// pending, or unknown command cannot authorize another attempt.
func (s *ProviderService) RetryProviderDeletionSession(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	generation uint64, issuance, failed identity.CommandID,
) (identity.CommandResult, error) {
	if _, err := identity.ParseCommandID(string(failed)); err != nil {
		return identity.CommandResult{}, sso.ErrInvalidInput
	}
	return s.applyProviderDeletionSession(ctx, provider, cascade, generation, issuance, failed)
}

func (s *ProviderService) applyProviderDeletionSession(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	generation uint64, issuance, failed identity.CommandID,
) (identity.CommandResult, error) {
	var zero identity.CommandResult
	if s == nil || s.pool == nil || ctx == nil || !providerID(s.updateOrganization) || !providerID(string(provider)) || generation == 0 {
		return zero, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return zero, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(issuance)); err != nil {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	repository, err := sessionpg.NewRepository(s.pool, s.config.Session)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	target, err := repository.ObserveSSOProviderDeletionSession(ctx, s.authentication.TenantID, issuance)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	original, protocol, revoked, err := target.Bindings()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	var namespace string
	switch protocol {
	case providerProtocolOIDC, providerProtocolOAuth2:
		namespace, err = ssoAccountProviderNamespace(organization.ID(s.updateOrganization), provider, protocol)
	case providerProtocolSAML:
		namespace, err = SSOSAMLAccountProviderNamespace(organization.ID(s.updateOrganization), provider)
	default:
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	rawCascade, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	p := &providerDeletionSessionPhase{service: s, admission: admission, repository: repository, target: target, original: original,
		provider: provider, cascade: cascade, rawCascade: rawCascade, generation: generation, issuance: issuance, protocol: protocol,
		failed: failed, namespace: namespace, contract: s.deletion.ConsumerContracts["identity/session"]}
	var present bool
	err = s.pool.Raw().QueryRow(ctx, providerDeletionSessionScopeSQL, p.scopeArgs()...).Scan(&present)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !present {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	return p.execute(ctx, revoked)
}

type providerDeletionSessionPhase struct {
	service    *ProviderService
	admission  providerAdmission
	repository *sessionpg.Repository
	target     sessionpg.SSOProviderDeletionSession
	original   session.SessionSpec
	provider   sso.ProviderID
	cascade    organization.CascadeID
	rawCascade []byte
	generation uint64
	issuance   identity.CommandID
	failed     identity.CommandID
	protocol   string
	namespace  string
	contract   kernel.StatusConsumerContract
	binding    identity.CommandBinding
	command    identity.Command
}

// The provider fence records permanent local denial, the committed deletion
// work and the exact pending session contract. The separate original account
// edge answers which provider issued this credential even after its authority
// becomes obsolete: no current bearer, membership, or enabled flag is needed.
const providerDeletionSessionScopeSQL = `SELECT true FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 JOIN identity.account_credentials m ON m.tenant_id=p.tenant_id AND m.user_id=$9 AND m.credential_id=$10
 JOIN identity.credential_references k ON (k.tenant_id,k.user_id,k.credential_id)=(m.tenant_id,m.user_id,m.credential_id)
 JOIN identity.accounts a ON (a.tenant_id,a.user_id,a.account_id)=(m.tenant_id,m.user_id,m.account_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled AND p.protocol=$6
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type='enterprise_provider.deletion_requested.v1'
 AND c.trigger_schema_version=1 AND u.consumer_id='identity/session' AND u.state='pending'
 AND u.contract_version=$7 AND u.contract_fingerprint=$8
 AND k.kind=3 AND k.owner='sso' AND k.version >= $11::numeric AND a.provider=$12`

func (p *providerDeletionSessionPhase) scopeArgs() []any {
	return []any{string(p.original.TenantID), p.service.updateOrganization, string(p.provider), p.rawCascade,
		strconv.FormatUint(p.generation, 10), p.protocol, int64(p.contract.Version), p.contract.Fingerprint[:],
		string(p.original.UserID), p.original.Authentication.CredentialID, strconv.FormatUint(p.original.Authentication.CredentialVersion, 10), p.namespace}
}

func (p *providerDeletionSessionPhase) intent() (identity.IdempotencyKey, identity.RequestIntent, error) {
	wire, err := json.Marshal([6]string{p.service.updateOrganization, string(p.provider), string(p.cascade), strconv.FormatUint(p.generation, 10), string(p.issuance), string(p.failed)})
	if err != nil {
		return identity.IdempotencyKey{}, identity.RequestIntent{}, err
	}
	digest := sha256.Sum256(append([]byte("sso.provider-deletion-session.v1\x00"), wire...))
	key, err := identity.NewIdempotencyKey([]byte(base64.RawURLEncoding.EncodeToString(digest[:])))
	if err != nil {
		return identity.IdempotencyKey{}, identity.RequestIntent{}, err
	}
	intent, err := identity.NewRequestIntent(p.attemptFields())
	return key, intent, err
}

func (p *providerDeletionSessionPhase) attemptFields() []identity.FeatureField {
	fields := p.scopeFields()
	if p.failed == "" {
		return fields
	}
	return append(fields, identity.FeatureField{Name: "provider.failed-session-command",
		Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.failed)}})
}

func (p *providerDeletionSessionPhase) scopeFields() []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.service.updateOrganization}},
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.provider)}},
		{Name: "provider.cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.cascade)}},
		{Name: "provider.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.generation}},
		{Name: "provider.protocol", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.protocol}},
		{Name: "provider.session-contract-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(p.contract.Version)}},
		{Name: "provider.session-contract-sha256", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.contract.Fingerprint[:]}},
		{Name: "provider.issuance-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.issuance)}},
		{Name: "session.target-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.original.SessionID}},
	}
}

func (p *providerDeletionSessionPhase) Descriptor() kernel.ContributorDescriptor {
	return sessionpg.SSOProviderDeletionSessionDescriptor()
}

func (p *providerDeletionSessionPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.registration().Operation}
}

func (p *providerDeletionSessionPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: sessionpg.SSOProviderDeletionSessionOperation()}
}

func (p *providerDeletionSessionPhase) transition() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: p.original.Version, AfterVersion: p.original.Version + 1}
}

func (p *providerDeletionSessionPhase) execute(ctx context.Context, revoked bool) (identity.CommandResult, error) {
	var zero identity.CommandResult
	s := p.service
	actor, err := p.admission.session.Session.Bindings()
	if err != nil || actor.SessionID == p.original.SessionID {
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
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	registration := p.registration()
	op := registration.Operation
	requestScope := p.requestScope(actor.UserID)
	reader := s.kernelDecisionFor(actor.UserID, "identity.user", string(actor.UserID), op.OperationID)
	if p.failed != "" {
		prior := providerRecovery(p.commandBinding(requestScope, p.failed))
		if err := p.requireFailedSessionCommand(ctx, coordinator, prior, reader); err != nil {
			return zero, err
		}
	}
	key, intent, err := p.intent()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	caller := s.kernelDecisionFor(actor.UserID, "identity.request-admission", op.OperationID, op.OperationID)
	selected, wire, err := coordinator.ResolvePreparedRequestKey(ctx, requestScope, key, intent, caller, registration, p)
	defer clear(wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	p.binding, err = p.RestoreRequestKey(ctx, selected, wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	id := p.binding.CommandID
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
		// Unrelated authority may have already revoked the target. Never
		// claim that an existing revocation is this generation's command.
		if revoked {
			return zero, sso.ErrConflict
		}
		fields, err := p.target.Fields()
		if err != nil {
			return zero, providerError(ctx, err)
		}
		p.command, err = identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op,
			Fields: append(p.attemptFields(), fields...)}, s.authentication.Bearer)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		plan, err := p.plan(registry)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		result, _, err = executeProviderFeatureCommand(ctx, coordinator, p.binding, p.command, plan)
	}
	matches := result.Validate() == nil && result.Binding == p.binding && result.Feature != nil && result.Feature.Operation == op
	// The coordinator returns a transport error alongside the exact Unknown
	// receipt when COMMIT loses acknowledgement. Preserve the retry anchor.
	if matches && result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: id}
	}
	if matches && result.Outcome == identity.CommitOutcomeNotCommitted && ctx.Err() == nil {
		return result, identity.NotCommittedError{CommandID: id}
	}
	if err != nil {
		return result, providerError(ctx, err)
	}
	transition := p.transition()
	if !matches || result.Outcome != identity.CommitOutcomeCommitted || result.Feature.BeforeVersion != transition.BeforeVersion ||
		result.Feature.AfterVersion != transition.AfterVersion {
		return zero, identity.UnknownCommitError{CommandID: id}
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

func (p *providerDeletionSessionPhase) plan(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	b, registration, lifecycle := p.binding, p.registration(), p.transition()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: p.admission.verified, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: "session", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "session", "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(lifecycle.AfterVersion, 10),
			"retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, "session", record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &registration, SubjectType: "session", Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}}, nil
}

func (p *providerDeletionSessionPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	f, ok := c.Feature()
	if !ok || c != p.command || f.Binding != p.binding || f.Operation != p.registration().Operation ||
		plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != "session" ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.transition() || len(plan.Audits) != 1 || plan.Audits[0].EventType != p.binding.OperationID ||
		!plan.Audits[0].Required || plan.Audits[0].RetentionClass != "protected" || plan.Capability != nil || plan.CapabilityIssuance != nil ||
		plan.CommandCounters != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.OTP != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerDeletionSessionPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	rows, err := w.Query(ctx, providerDeletionSessionScopeSQL+" FOR SHARE OF p,c,u,m,k,a", p.scopeArgs()...)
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
	var present bool
	if err := rows.Scan(&present); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if !present || rows.Next() || rows.Err() != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	rows.Close()
	receipt, err := p.repository.ApplySSOProviderDeletionSession(ctx, w, p, c, p.target)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.service.deletionSessionSettlement {
		if err := p.linkCommittedSessionRevocation(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return receipt, nil
}

func (p *providerDeletionSessionPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || registration != p.registration() || lifecycle != p.transition() {
		return identity.ForbiddenError{}
	}
	return requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, b, true)
}

func (p *providerDeletionSessionPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.repository.RecoverSSOProviderDeletionSession(ctx, w, p, p.target)
}
