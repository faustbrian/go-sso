package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

var _ kernel.SSODomainChallengeIssuanceContributor = (*domainChallengeIssuer)(nil)

func (p *domainChallengeIssuer) issue(ctx context.Context) (identity.CommandResult, error) {
	if p == nil || p.coordinator == nil || ctx == nil {
		return identity.CommandResult{}, sso.ErrInvalidInput
	}
	declaration, err := p.plan(false)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return p.coordinator.ExecutePreparedFeature(ctx, p.command, declaration)
}

func (p *domainChallengeIssuer) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.service == nil || command != p.command || plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Operation: kernel.SSODomainChallengeOperation(), Contributor: p.Descriptor()}) || plan.SubjectType != "sso_domain_challenge" || plan.Lifecycle == nil || *plan.Lifecycle != kernel.SSODomainChallengeLifecycle(p.intent.Generation) || plan.CommandCounters == nil || *plan.CommandCounters != p.counter || len(plan.Audits) != 1 || plan.Audits[0].EventType != domainChallengeIssueAudit || !plan.Audits[0].Required || plan.Capability != nil || plan.OTP != nil || plan.Delivery != nil {
		return sso.ErrForbidden
	}
	intent, ok := kernel.SSODomainChallengeCommandIntent(command)
	if !ok || intent != p.intent {
		return sso.ErrForbidden
	}
	if plan.CapabilityIssuance != nil {
		issuance, err := p.prepared.Plan()
		if p.generation == 0 || err != nil || !reflect.DeepEqual(plan.CapabilityIssuance, &issuance) {
			return sso.ErrForbidden
		}
	}
	return nil
}
func (p *domainChallengeIssuer) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(command, plan)
}

func (p *domainChallengeIssuer) plan(final bool) (kernel.CommandPlan, error) {
	if p == nil || p.registry == nil || p.coordinator == nil {
		return kernel.CommandPlan{}, sso.ErrForbidden
	}
	spec, _ := p.command.Feature()
	b := spec.Binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	lifecycle := kernel.SSODomainChallengeLifecycle(p.intent.Generation)
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.issuedAt, Action: domainChallengeIssueAudit, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "sso_domain_challenge", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "sso_domain_challenge", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(lifecycle.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, spec.Operation, "sso_domain_challenge", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	var contributors []kernel.ContributorDescriptor
	for _, descriptor := range p.registry.Descriptors() {
		if descriptor != p.crypto.Issuer.Descriptor() {
			contributors = append(contributors, descriptor)
		}
	}
	plan := kernel.CommandPlan{Contributors: contributors, Feature: &kernel.FeatureRegistration{Operation: spec.Operation, Contributor: p.Descriptor()}, SubjectType: "sso_domain_challenge", Lifecycle: &lifecycle, CommandCounters: &p.counter, Audits: []kernel.AuditPlan{{EventType: domainChallengeIssueAudit, SchemaVersion: 1, RetentionClass: "protected", RetentionPolicyVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, BindingDigest: digest}}}
	if !final {
		return p.coordinator.PrepareFeaturePreparationPlan(p.command, plan)
	}
	issuance, err := p.prepared.Plan()
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	plan.CapabilityIssuance = &issuance
	plan.Contributors = append(plan.Contributors, issuance.Contributor)
	return p.coordinator.PrepareCommandPlan(b, p.command, plan)
}

func (p *domainChallengeIssuer) requireCurrent(ctx context.Context, w kernel.Work, command identity.Command, preparation bool) error {
	if p == nil || p.service == nil || p.service.directoryBrowser == nil || command != p.command || !p.service.directoryBrowser.valid(p.admission.session.Session, true) {
		return sso.ErrForbidden
	}
	var err error
	if preparation {
		err = w.RequireSSODomainChallengePreparationCommand(ctx, p, command, p.intent)
	} else {
		err = w.RequireSSODomainChallenge(ctx, p, command, p.intent)
	}
	if err != nil {
		return err
	}
	spec, _ := command.Feature()
	if err := requireProviderAdminSession(ctx, w, p, command, p.service.config, p.admission, spec.Binding, true); err != nil {
		return err
	}
	if p.intent.ProviderID != "" {
		return p.provider.require(ctx, w, p.service, p.intent)
	}
	return nil
}
func (p *domainChallengeIssuer) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.requireCurrent(ctx, w, c, true)
}
func (p *domainChallengeIssuer) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.requireCurrent(ctx, w, c, false); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.store.stage(ctx, w, p, c, p.claim, p.wire); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.crypto.Issuer.Stage(ctx, w, p.prepared); err != nil {
		return identity.FeatureReceipt{}, err
	}
	life := kernel.SSODomainChallengeLifecycle(p.intent.Generation)
	return identity.FeatureReceipt{Operation: kernel.SSODomainChallengeOperation(), BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}, nil
}
func (p *domainChallengeIssuer) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.requireCurrent(ctx, w, c, false); err != nil {
		return err
	}
	return p.store.checkSelected(ctx, w, p, c, p.claim, p.wire)
}

type domainChallengeNativeAdmission struct{ owner *domainChallengeIssuer }

func (a domainChallengeNativeAdmission) Check(ctx context.Context) error {
	p := a.owner
	if ctx == nil || p == nil || p.service == nil || p.service.directoryBrowser == nil || !p.service.directoryBrowser.valid(p.admission.session.Session, true) {
		return sso.ErrForbidden
	}
	now := p.service.config.Clock.Now()
	if p.admission.session.ValidateAt(now) != nil || now.Before(p.admission.verified) || !now.Before(p.admission.until) || now.Before(p.issuedAt) || !now.Before(p.expiresAt) {
		return sso.ErrForbidden
	}
	return ctx.Err()
}
func (a domainChallengeNativeAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	if err := a.Check(ctx); err != nil {
		return nil, err
	}
	return a.owner.generate(ctx, a.owner.command, generation)
}
func (p *domainChallengeIssuer) PrepareFeatureAdmission(ctx context.Context, c identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if p == nil || c != p.command {
		return nil, sso.ErrForbidden
	}
	admission := domainChallengeNativeAdmission{p}
	return admission, admission.Check(ctx)
}
func (p *domainChallengeIssuer) RestoreFeatureAdmission(ctx context.Context, c identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if err := p.restoreNative(ctx, c, generation, wire); err != nil {
		return nil, err
	}
	admission := domainChallengeNativeAdmission{p}
	return admission, admission.Check(ctx)
}

func (p *domainChallengeIssuer) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || p.generation == 0 || len(p.wire) == 0 {
		return kernel.RecoveryUnknown, sso.ErrForbidden
	}
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || feature != (kernel.FeatureRegistration{Operation: kernel.SSODomainChallengeOperation(), Contributor: p.Descriptor()}) || life != kernel.SSODomainChallengeLifecycle(p.intent.Generation) {
		return kernel.RecoveryUnknown, sso.ErrForbidden
	}
	spec, _ := p.command.Feature()
	if b != spec.Binding {
		return kernel.RecoveryUnknown, sso.ErrForbidden
	}
	prepared, err := authenticateDomainChallengePrepared(ctx, p.store, b, p.intent, p.wire)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	hash := sha256.Sum256(p.wire)
	rows, err := w.Query(ctx, `SELECT preparation_digest,preparation_generation::text,challenge_digest
 FROM sso.domain_challenge_generation_history WHERE tenant_id=$1 AND command_id=$2
 AND organization_id=$3 AND claim_id=$4 AND canonical_domain=$5 AND ownership_version=$6::numeric
 AND claim_version=$7::numeric AND generation=$8::numeric AND method=$9 AND actor_id=$10
 AND issued_at=$11 AND expires_at=$12 AND capability_envelope=$13`, string(b.TenantID), string(b.CommandID), p.intent.OrganizationID, p.intent.ClaimID, p.intent.Domain, strconv.FormatUint(p.intent.OwnershipVersion, 10), strconv.FormatUint(p.intent.ClaimVersion, 10), strconv.FormatUint(p.intent.Generation, 10), p.intent.Method, string(b.UserID), prepared.IssuedAt, prepared.ExpiresAt, prepared.Ciphertext)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var preparationDigest, digest []byte
	var generation string
	if err := rows.Scan(&preparationDigest, &generation, &digest); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !bytes.Equal(preparationDigest, hash[:]) || !bytes.Equal(digest, prepared.Digest[:]) || generation != strconv.FormatUint(p.generation, 10) || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, sso.ErrUnavailable
	}
	return kernel.RecoveryCommitted, nil
}
