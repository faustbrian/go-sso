package postgres

import (
	"context"
	"strconv"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

const breakGlassIssuePolicyQuery = `SELECT version::text FROM sso_providers.enforcement_policies
WHERE tenant_id=$1 AND organization_id=$2 FOR SHARE`

type breakGlassIssuePhase struct {
	admin     *EnforcementAdminAdmissionService
	admission *enforcementAdminEvidence
	csrf      session.CSRFToken
	recipient identity.UserStatusRecord
	intent    kernel.SSOBreakGlassIssueIntent
	command   identity.Command
	issuer    *capabilitypg.Issuer
	prepared  capabilitypg.PreparedIssuance
}

func (*breakGlassIssuePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SSOBreakGlassIssueDescriptor()
}

func (*breakGlassIssuePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SSOBreakGlassIssueOperation()}
}

func (p *breakGlassIssuePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	declared, err := p.prepared.Plan()
	actual := plan.CapabilityIssuance
	if p.admin == nil || c != p.command || plan.Lifecycle != nil || plan.SubjectType != "organization" ||
		plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: kernel.SSOBreakGlassIssueOperation()}) ||
		err != nil || actual == nil || actual.Contributor != declared.Contributor || len(actual.Grants) != 1 || len(declared.Grants) != 1 ||
		actual.Grants[0] != declared.Grants[0] {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *breakGlassIssuePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.requireOriginal(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.issuer.Stage(ctx, w, p.prepared); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.SSOBreakGlassIssueOperation(), BeforeVersion: p.intent.PolicyVersion, AfterVersion: p.intent.PolicyVersion}, nil
}

func (p *breakGlassIssuePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.requireOriginal(ctx, w, c)
}

// The capability and audit owners prove their own durable effects. This
// contributor created no domain row and never reconstructs credential bytes.
func (*breakGlassIssuePhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryNotCommitted, nil
}

func (p *breakGlassIssuePhase) requireOriginal(ctx context.Context, w kernel.Work, c identity.Command) error {
	claim := p.admission
	if ctx == nil || p.admin == nil || p.issuer == nil || claim == nil || claim.owner != p.admin ||
		claim.purpose != observeBreakGlassIssue || c != p.command || !claim.validAt(p.admin.clock.Now()) {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	binding, _, _, err := w.FeatureScope(p)
	if err != nil {
		return err
	}
	if err := w.RequireActiveUserStatus(ctx, p, p.recipient); err != nil {
		return err
	}
	if err := p.admin.requireObservedActor(ctx, w, p, binding, claim, p.csrf, func(actor identity.UserID, factorID string, expected mfapg.TOTPSessionFactorState) error {
		return mfapg.RequireSSOBreakGlassIssueActorTOTP(ctx, w, p, c, actor, factorID, expected)
	}); err != nil {
		return err
	}
	if err := requireBreakGlassIssuePolicy(ctx, w, binding, p.intent.PolicyVersion); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !breakGlassIssueTimely(claim, p.intent.IssuedAt, now) {
		return identity.ForbiddenError{}
	}
	return nil
}

func requireBreakGlassIssuePolicy(ctx context.Context, w kernel.Work, binding identity.CommandBinding, expected uint64) error {
	rows, err := w.Query(ctx, breakGlassIssuePolicyQuery, string(binding.TenantID), binding.RecordID)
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
	var version string
	if err := rows.Scan(&version); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	if version != strconv.FormatUint(expected, 10) {
		return identity.ForbiddenError{}
	}
	return nil
}

// breakGlassIssueTimely revalidates break-glass issue evidence inside Work.
// The intent's IssuedAt is the admission's evaluation time on the application
// clock, so it is compared with that clock, not with database time.
func breakGlassIssueTimely(claim *enforcementAdminEvidence, issuedAt, databaseNow time.Time) bool {
	return claim.validAtDatabase(databaseNow) && !claim.owner.clock.Now().Before(issuedAt)
}
