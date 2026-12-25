package postgres

import (
	"context"
	"encoding/base64"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const providerLoginRetirementSubject = "sso_provider_login"

// RetireUnstartedProviderLogin replaces executable custody for one exact OIDC,
// OAuth2, or SP-initiated SAML sign-in that never entered callback execution.
// The selected service must use the same primary and tenant and retain the
// original binding keys.
// The caller needs current provider deletion authority. A matching retry can
// observe original local retirement; it cannot claim external cleanup, erase
// held or uncertain work, or acknowledge the provider's deletion consumer.
func (s *ProviderService) RetireUnstartedProviderLogin(ctx context.Context, login *ProviderLoginService, provider sso.ProviderID, cascade organization.CascadeID, start identity.CommandID) error {
	return s.retireProviderLogin(ctx, login, provider, cascade, start, providerLoginRetirementUnclaimed)
}

// RetireReconciledProviderLogin replaces the executable binding of one
// OIDC, OAuth2 or SP-initiated SAML sign-in after provider deletion and a
// canonical terminal dependency-failure rollback for its exact callback. The callback's receipt
// and unused terminal capability are preserved. This operation does not
// perform reconciliation or accept a live claim, expiry, or unknown outcome
// as proof. It uses the same deletion authority and hold checks as
// RetireUnstartedProviderLogin and does not acknowledge provider cleanup.
func (s *ProviderService) RetireReconciledProviderLogin(ctx context.Context, login *ProviderLoginService, provider sso.ProviderID, cascade organization.CascadeID, start identity.CommandID) error {
	return s.retireProviderLogin(ctx, login, provider, cascade, start, providerLoginRetirementReconciled)
}

func (s *ProviderService) retireProviderLogin(ctx context.Context, login *ProviderLoginService, provider sso.ProviderID, cascade organization.CascadeID, start identity.CommandID, basis providerCustodyRetirementBasis) error {
	if ctx == nil || s == nil || s.pool == nil || login == nil || login.router == nil || login.router.pool != s.pool ||
		login.config.TenantID != s.authentication.TenantID || !providerID(string(provider)) || !providerID(s.updateOrganization) {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(start)); err != nil {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return sso.ErrInvalidInput
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil || len(raw) != 16 {
		return sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return err
	}
	prepared, already, err := s.prepareProviderLoginRetirement(ctx, login, provider, raw, start, basis)
	defer clear(prepared.terminal)
	if err != nil || already {
		return err
	}
	p := &providerCustodyRetirementPhase{service: s, admission: admission, provider: provider, cascade: raw, prepared: prepared}
	if err := p.execute(ctx, cascade, start); err != nil {
		return providerError(ctx, err)
	}
	return nil
}

type providerCustodyRetirementPhase struct {
	service   *ProviderService
	admission providerAdmission
	provider  sso.ProviderID
	cascade   []byte
	prepared  providerCustodyRetirement
	binding   identity.CommandBinding
	command   identity.Command
}

func (p *providerCustodyRetirementPhase) Descriptor() kernel.ContributorDescriptor {
	if p.prepared.basis.logoutSubject() {
		return kernel.SSOSAMLLogoutSubjectRetirementDescriptor()
	}
	if p.prepared.basis.logoutRequest() {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.saml-logout-request-retirement", Version: 1}
	}
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-login-retirement", Version: 1}
}

func (p *providerCustodyRetirementPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

func (p *providerCustodyRetirementPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}

func (p *providerCustodyRetirementPhase) operation() identity.FeatureOperation {
	var action, schema string
	switch p.prepared.basis {
	case providerLoginRetirementUnclaimed:
		action, schema = "identity.sso.provider-login.retire-unstarted", "sso-provider-login-retirement-v1"
	case providerLoginRetirementReconciled:
		action, schema = "identity.sso.provider-login.retire-reconciled", "sso-provider-login-reconciled-retirement-v1"
	case providerLoginRetirementUnclaimedSAMLIDP:
		action, schema = "identity.sso.saml-idp-confirmation.retire-unstarted", "sso-saml-idp-confirmation-retirement-v1"
	case providerRetirementSAMLLogoutSubject:
		return kernel.SSOSAMLLogoutSubjectRetirementOperation()
	case providerRetirementSAMLLogoutSubjectRevoked:
		return kernel.SSOSAMLLogoutSubjectRevokedRetirementOperation()
	case providerRetirementSAMLLogoutSubjectExpired:
		return kernel.SSOSAMLLogoutSubjectExpiredRetirementOperation()
	case providerRetirementSAMLLogoutRequest:
		action, schema = "identity.sso.saml-logout-request.retire", "sso-saml-logout-request-retirement-v1"
	case providerRetirementSAMLLogoutRequestExpired:
		action, schema = "identity.sso.saml-logout-request.retire-expired", "sso-saml-logout-request-expired-retirement-v1"
	default:
		return identity.FeatureOperation{}
	}
	return identity.FeatureOperation{Owner: "sso", OperationID: action, SchemaID: schema,
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (p *providerCustodyRetirementPhase) lifecycle() kernel.LifecyclePlan {
	if p.prepared.basis.logoutSubject() {
		return kernel.SSOSAMLLogoutSubjectRetirementLifecycle()
	}
	if p.prepared.basis.logoutRequest() {
		return kernel.LifecyclePlan{EventType: "sso.saml_logout_request.retired.v1", AfterVersion: 1}
	}
	return kernel.LifecyclePlan{EventType: "sso.provider_login.retired.v1", AfterVersion: 1}
}

func (p *providerCustodyRetirementPhase) subjectType() string {
	if p.prepared.basis.logoutSubject() {
		return "sso_saml_logout_subject"
	}
	if p.prepared.basis.logoutRequest() {
		return "sso_saml_logout_request"
	}
	return providerLoginRetirementSubject
}

func (p *providerCustodyRetirementPhase) execute(ctx context.Context, cascade organization.CascadeID, start identity.CommandID) error {
	s := p.service
	bound, err := p.admission.session.Session.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	fields, err := sessionpg.OriginalSessionFields(p.admission.session.Session)
	if err != nil {
		return identity.ForbiddenError{}
	}
	digest := identity.FeatureField{Name: "provider.pending-binding-sha256", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.prepared.originalDigest[:]}}
	switch p.prepared.basis {
	case providerRetirementSAMLLogoutSubject:
		if p.prepared.logoutSubject == nil {
			return identity.ForbiddenError{}
		}
		proof, err := p.prepared.logoutSubject.revocation.Fields()
		if err != nil {
			return err
		}
		fields = append(fields, proof...)
		digest.Name = "provider.subject-envelope-sha256"
	case providerRetirementSAMLLogoutSubjectRevoked, providerRetirementSAMLLogoutSubjectExpired:
		subject := p.prepared.logoutSubject
		if subject == nil {
			return identity.ForbiddenError{}
		}
		fields = append(fields,
			identity.FeatureField{Name: "provider.target-session", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: subject.revocation.SessionID}},
			identity.FeatureField{Name: "provider.target-user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(subject.revocation.UserID)}})
		digest.Name = "provider.subject-envelope-sha256"
	case providerRetirementSAMLLogoutRequest:
		proof := p.prepared.logoutRequest
		if proof == nil {
			return identity.ForbiddenError{}
		}
		digest.Name = "provider.logout-request-envelope-sha256"
		if proof.relay {
			fields = append(fields, identity.FeatureField{Name: "provider.logout-relay", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "true"}})
		}
		fields = append(fields,
			identity.FeatureField{Name: "provider.logout-response-id-sha256", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: proof.responseID[:]}},
			identity.FeatureField{Name: "provider.logout-response-sha256", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: proof.response[:]}},
		)
	case providerRetirementSAMLLogoutRequestExpired:
		proof := p.prepared.logoutRequest
		if proof == nil {
			return identity.ForbiddenError{}
		}
		digest.Name = "provider.logout-request-envelope-sha256"
		if proof.relay {
			fields = append(fields, identity.FeatureField{Name: "provider.logout-relay", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "true"}})
		}
		fields = append(fields, identity.FeatureField{Name: "provider.logout-request-expires-at",
			Value: identity.FeatureValue{Kind: identity.FeatureText, Text: proof.expiresAt.UTC().Format(time.RFC3339Nano)}})
	default:
		fields = append(fields, identity.FeatureField{Name: "provider.callback-command",
			Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.prepared.callback)}})
	}
	fields = append(fields,
		identity.FeatureField{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.updateOrganization}},
		identity.FeatureField{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.provider)}},
		identity.FeatureField{Name: "provider.deletion-cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(cascade)}},
		identity.FeatureField{Name: "provider.protocol", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.prepared.protocol}},
		digest)
	id, err := identity.NewCommandID()
	if err != nil {
		return identity.UnavailableError{}
	}
	op := p.operation()
	p.binding = identity.CommandBinding{CommandID: id, TenantID: bound.TenantID, UserID: bound.UserID, ActorID: identity.ActorID(bound.UserID),
		ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: string(start), CorrelationID: string(id), PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion}
	p.command, err = identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: fields}, s.authentication.Bearer)
	if err != nil {
		return err
	}
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, auditing, lifecycle, p})
	if err != nil {
		return err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.config.Coordinator)
	if err != nil {
		return err
	}
	plan, err := p.plan(registry)
	if err != nil {
		return err
	}
	result, _, err := executeProviderFeatureCommand(ctx, coordinator, p.binding, p.command, plan)
	if err != nil {
		return err
	}
	if result.Binding != p.binding || result.Outcome != identity.CommitOutcomeCommitted || result.Validate() != nil ||
		result.Feature == nil || result.Feature.Operation != op || result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 1 {
		return identity.UnknownCommitError{CommandID: id}
	}
	return nil
}

func (p *providerCustodyRetirementPhase) plan(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	b, registration, lifecycle := p.binding, p.registration(), p.lifecycle()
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
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.RecordID,
			"aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, subject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &registration, SubjectType: subject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}}, nil
}

func (p *providerCustodyRetirementPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	f, ok := c.Feature()
	if c != p.command || !ok || f.Binding != p.binding || f.Operation != p.operation() ||
		plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != p.subjectType() ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || len(plan.Audits) != 1 || plan.Audits[0].EventType != p.binding.OperationID ||
		!plan.Audits[0].Required || plan.Audits[0].RetentionClass != "protected" || plan.Capability != nil || plan.CapabilityIssuance != nil ||
		plan.CommandCounters != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.OTP != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerCustodyRetirementPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || registration != p.registration() || lifecycle != p.lifecycle() {
		return identity.ForbiddenError{}
	}
	return requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, b, true)
}

// The admitted tombstone is permanent. A previously admitted callback holds
// the provider through its claim commit. Global absence observed after the
// tombstone or the exact immutable noncommit receipt cannot turn into a
// new admitted callback before this write.
// Lock the current hold and exact frozen deletion before changing login custody.
const retireUnstartedProviderLoginSQL = `WITH deleted AS MATERIALIZED (
 SELECT p.metadata_version FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled AND p.protocol=$9
 AND p.deletion_cascade_id=$4 AND c.aggregate_version=p.metadata_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold FOR SHARE OF p,c
 ) UPDATE sso_providers.login_transactions l
 SET completed_at=clock_timestamp(),verifier_envelope=NULL,binding_envelope=$8 FROM deleted
 WHERE l.start_command_id=$5 AND l.tenant_id=$1 AND l.organization_id=$2 AND l.provider_id=$3 AND l.protocol=$9
 AND l.callback_command_id=$6 AND l.provider_version<deleted.metadata_version AND l.completed_at IS NULL
 AND ((l.protocol IN ('oidc','oauth2') AND l.pkce_key_version IS NOT NULL AND l.pkce_commitment IS NOT NULL AND l.verifier_envelope IS NOT NULL)
   OR (l.protocol='saml' AND l.pkce_key_version IS NULL AND l.pkce_commitment IS NULL AND l.verifier_envelope IS NULL))
 AND sha256(l.binding_envelope)=$7`

func (p *providerCustodyRetirementPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	prepared := p.prepared
	if prepared.basis == providerLoginRetirementUnclaimedSAMLIDP {
		return p.applySAMLIDPConfirmationRetirement(ctx, w)
	}
	if prepared.basis == providerRetirementSAMLLogoutSubject {
		return p.applySAMLLogoutSubjectRetirement(ctx, w, c)
	}
	if prepared.basis == providerRetirementSAMLLogoutSubjectRevoked || prepared.basis == providerRetirementSAMLLogoutSubjectExpired {
		return p.applySAMLLogoutSubjectSessionEndRetirement(ctx, w)
	}
	if prepared.basis == providerRetirementSAMLLogoutRequest {
		return p.applySAMLLogoutRequestRetirement(ctx, w)
	}
	if prepared.basis == providerRetirementSAMLLogoutRequestExpired {
		return p.applyExpiredSAMLLogoutRequestRetirement(ctx, w)
	}
	switch prepared.protocol {
	case providerProtocolOIDC, providerProtocolOAuth2, providerProtocolSAML:
	default:
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if prepared.originalDigest == ([32]byte{}) || prepared.callback == "" || len(prepared.terminal) == 0 || len(prepared.terminal) > 65536 {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	count, err := w.Exec(ctx, retireUnstartedProviderLoginSQL, string(p.binding.TenantID), p.service.updateOrganization, string(p.provider), p.cascade,
		p.binding.RecordID, string(prepared.callback), prepared.originalDigest[:], prepared.terminal, prepared.protocol)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}

func (p *providerCustodyRetirementPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || b != p.binding || registration != p.registration() || lifecycle != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	return kernel.RecoveryNotCommitted, nil
}
