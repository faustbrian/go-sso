package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

// The selected owner must be able to sign in independently of the IdP and
// must actually have permission to issue a grant after activation. Keep the
// separately authorized issue observation; the update permission alone is
// insufficient. This observes readiness only and never issues a grant for a
// future policy revision.
type enforcementRecoveryReadiness struct {
	issuer *BreakGlassIssueService
	issue  EnforcementAdminAdmission
}

func (s *BreakGlassIssueService) observeEnforcementRecovery(ctx context.Context, req EnforcementAdminRequest, update EnforcementAdminAdmission) (enforcementRecoveryReadiness, error) {
	if s == nil || s.admin == nil || s.config.Authorization == nil || ctx == nil {
		return enforcementRecoveryReadiness{}, sso.ErrInvalidInput
	}
	claim, err := s.admin.observe(ctx, req, observeBreakGlassIssue, s.config.Authorization.ObserveBreakGlassIssueAuthorization)
	if err != nil {
		return enforcementRecoveryReadiness{}, err
	}
	evidence := enforcementRecoveryReadiness{issuer: s, issue: claim}
	if !evidence.matches(update) {
		return enforcementRecoveryReadiness{}, sso.ErrForbidden
	}
	return evidence, nil
}

func (e enforcementRecoveryReadiness) matches(update EnforcementAdminAdmission) bool {
	issue, change := e.issue.state, update.state
	if e.issuer == nil || e.issuer.admin == nil || issue == nil || change == nil || change.owner == nil ||
		issue.owner != e.issuer.admin || issue.purpose != observeBreakGlassIssue || change.purpose != observeEnforcementUpdate ||
		issue.owner.policy != change.owner.policy || e.issue.Actor() == "" || e.issue.Actor() != update.Actor() {
		return false
	}
	a, b := issue.organization, change.organization
	if a.TenantID != b.TenantID || a.OrganizationID != b.OrganizationID || a.Version != b.Version ||
		a.CredentialVersion != b.CredentialVersion || a.Actor != b.Actor {
		return false
	}
	return sameEnforcementRecoverySession(issue.session.Session, change.session.Session)
}

func sameEnforcementRecoverySession(a, b session.Session) bool {
	left, leftErr := a.Bindings()
	right, rightErr := b.Bindings()
	if leftErr != nil || rightErr != nil || left.TenantID != right.TenantID || left.UserID != right.UserID ||
		left.SessionID != right.SessionID || left.Version != right.Version || left.FamilyID != right.FamilyID || left.FamilyVersion != right.FamilyVersion {
		return false
	}
	lf, lfErr := a.MFAAuthentication().Bindings()
	rf, rfErr := b.MFAAuthentication().Bindings()
	return lfErr == nil && rfErr == nil && lf.Method == "totp" && rf.Method == "totp" &&
		lf.FactorID == rf.FactorID && lf.EnrollmentVersion == rf.EnrollmentVersion && lf.FactorAuthorityVersion == rf.FactorAuthorityVersion &&
		lf.CommandID == rf.CommandID && lf.PrimaryCommandID == rf.PrimaryCommandID
}

func (e enforcementRecoveryReadiness) require(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, update EnforcementAdminAdmission, csrf session.CSRFToken) error {
	if ctx == nil || !e.matches(update) || !e.issue.state.validAt(e.issuer.admin.clock.Now()) {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil || registration.Operation != enforcementAdminUpdate || registration.Contributor != enforcementAdminContributor {
		return identity.ForbiddenError{}
	}
	return e.issuer.admin.requireObservedActor(ctx, w, owner, binding, e.issue.state, csrf, func(actor identity.UserID, factorID string, expected mfapg.TOTPSessionFactorState) error {
		return mfapg.RequireSSOEnforcementRecoveryTOTP(ctx, w, owner, command, actor, factorID, expected)
	})
}
