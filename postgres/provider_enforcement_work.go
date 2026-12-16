package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

var enforcementAdminUpdate = identity.FeatureOperation{
	Owner: "sso", OperationID: "identity.sso.enforcement.update", SchemaID: "identity.sso.enforcement.update.native-v1",
	SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
	VersionPolicy: identity.FeatureVersionSequential,
}

var enforcementAdminContributor = kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.enforcement", Version: 1}

// RequireForUpdate fences the original authenticated administrator and
// organization inside both protected callbacks of one enforcement update.
// The owner must call it during ApplyFeature and CheckFeatureCommit, propagate
// all failures, and separately enforce the policy revision and lockout rules.
// It accepts only this service's original observation and current CSRF for
// the same session. It neither updates policy nor renews any observation.
func (s *EnforcementAdminAdmissionService) RequireForUpdate(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, admission EnforcementAdminAdmission, csrf session.CSRFToken) error {
	claim := admission.state
	if ctx == nil || s == nil || claim == nil || claim.owner != s || claim.purpose != observeEnforcementUpdate || s.clock == nil || !claim.validAt(s.clock.Now()) {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil || registration.Contributor != enforcementAdminContributor || registration.Operation != enforcementAdminUpdate ||
		lifecycle.BeforeVersion == 0 || enforcementAdminUpdate.ValidateRecordVersions(lifecycle.BeforeVersion, lifecycle.AfterVersion) != nil ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(admission.Actor()) || binding.UserID != admission.Actor() ||
		binding.TenantID != claim.organization.TenantID || binding.RecordID != string(claim.organization.OrganizationID) ||
		authorization.Revision(binding.PolicyVersion) != s.policy {
		return identity.ForbiddenError{}
	}
	return s.requireObservedActor(ctx, w, owner, binding, claim, csrf, func(actor identity.UserID, factorID string, expected mfapg.TOTPSessionFactorState) error {
		return mfapg.RequireSSOEnforcementRecoveryTOTP(ctx, w, owner, command, actor, factorID, expected)
	})
}

// The SSO native caller selects and validates the exact operation first.
func (s *EnforcementAdminAdmissionService) requireObservedActor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, binding identity.CommandBinding, claim *enforcementAdminEvidence, csrf session.CSRFToken, requireFactor func(identity.UserID, string, mfapg.TOTPSessionFactorState) error) error {
	actor := claim.organization.Actor.UserID
	if binding.TenantID != claim.organization.TenantID || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(actor) ||
		binding.RecordID != string(claim.organization.OrganizationID) || authorization.Revision(binding.PolicyVersion) != s.policy {
		return identity.ForbiddenError{}
	}
	record := claim.session.Session
	synchronizer, err := record.CSRFState().Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	key, ok := s.csrfKeys[synchronizer.KeyVersion]
	if !ok || record.CSRFState().Check(synchronizer.Binding, csrf, key) != nil {
		return identity.ForbiddenError{}
	}
	// The local read key names the authenticated actor. The immutable command
	// remains bound to the operation's original user, which can be a recipient.
	actorBinding := binding
	actorBinding.UserID = actor
	directory, credential, policy, err := sessionpg.OriginalMFAPasswordSessionAdmission(s.profile, record, actorBinding)
	if err != nil {
		return err
	}
	factor, err := record.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, owner, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, owner, policy); err != nil {
		return err
	}
	if err := requireFactor(actor, factor.FactorID, mfapg.TOTPSessionFactorState{
		EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion,
	}); err != nil {
		return err
	}
	if err := sessionpg.RequireCSRF(ctx, w, s.sessionStore, record, csrf, key); err != nil {
		return err
	}
	if err := s.organization.RequireCredentialAuthority(ctx, w, owner, claim.organization); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !claim.validAtDatabase(now) {
		return identity.ForbiddenError{}
	}
	return nil
}
