package postgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const enforcementActivationEvent = "identity.sso.enforcement.updated.v1"

// enforcementActivationPhase owns the disabled-to-required mutation. The
// coordinator owns its transaction, audit, lifecycle result and journal.
type enforcementActivationPhase struct {
	command     identity.Command
	lifecycle   kernel.LifecyclePlan
	admin       *EnforcementAdminAdmissionService
	admission   EnforcementAdminAdmission
	csrf        session.CSRFToken
	provider    sso.ProviderID
	route       enforcementProviderReadiness
	recovery    enforcementRecoveryReadiness
	recoverable enforcementRecoveryOwner
	// domain is the routed verified domain bound in the command intent; it is
	// recorded as the successor revision's enforcement domain set.
	domain string
}

func (*enforcementActivationPhase) Descriptor() kernel.ContributorDescriptor {
	return enforcementAdminContributor
}

func (*enforcementActivationPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{enforcementAdminUpdate}
}

func (p *enforcementActivationPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: enforcementAdminUpdate}
	if p.admin == nil || p.admission.state == nil || command != p.command || plan.SubjectType != "organization" ||
		plan.Feature == nil || *plan.Feature != registration || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle ||
		p.lifecycle.EventType != enforcementActivationEvent || !validEnforcementActivationPredecessor(p.lifecycle.BeforeVersion) ||
		enforcementAdminUpdate.ValidateRecordVersions(p.lifecycle.BeforeVersion, p.lifecycle.AfterVersion) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *enforcementActivationPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	binding, err := p.requireActivationAuthority(ctx, w, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := stageEnforcementActivation(ctx, w, binding, p.lifecycle, p.recoverable, p.domain); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireUsableSuccessor(ctx, w, binding); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: enforcementAdminUpdate, BeforeVersion: p.lifecycle.BeforeVersion, AfterVersion: p.lifecycle.AfterVersion}, nil
}

func (p *enforcementActivationPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	binding, err := p.requireActivationAuthority(ctx, w, command)
	if err != nil {
		return err
	}
	return p.requireUsableSuccessor(ctx, w, binding)
}

func (p *enforcementActivationPhase) requireActivationAuthority(ctx context.Context, w kernel.Work, command identity.Command) (identity.CommandBinding, error) {
	if ctx == nil || p.admin == nil || command != p.command {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	if err := p.admin.RequireForUpdate(ctx, w, p, command, p.admission, p.csrf); err != nil {
		return identity.CommandBinding{}, err
	}
	if err := p.recovery.require(ctx, w, p, command, p.admission, p.csrf); err != nil {
		return identity.CommandBinding{}, err
	}
	if err := p.route.require(ctx, w, p, command, p.provider); err != nil {
		return identity.CommandBinding{}, err
	}
	binding, _, lifecycle, err := w.FeatureScope(p)
	if err != nil || lifecycle != p.lifecycle || binding.UserID != p.recoverable.user {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	return binding, nil
}

func (p *enforcementActivationPhase) requireUsableSuccessor(ctx context.Context, w kernel.Work, binding identity.CommandBinding) error {
	if err := requireEnforcementActivationRecord(ctx, w, binding, p.lifecycle.AfterVersion, p.recoverable, p.domain); err != nil {
		return err
	}
	// Test the original authenticated owner's independent password/TOTP path
	// against the actual successor and every other current organization in
	// the same transaction. Readiness is not a new authentication or session.
	if err := checkEnforcementSigninPolicy(ctx, w, p.recoverable.readinessIntent(), binding.TenantID, binding.UserID); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	route, err := p.route.authority.route.Bindings()
	if err != nil || p.route.owner == nil ||
		!enforcementActivationTimely(p.admission.state, p.recovery.issue.state, p.route.owner.config.Clock, route, p.route.authority.organization, now) {
		return identity.ForbiddenError{}
	}
	return nil
}

// No external participant is invoked. The policy row and the coordinator
// receipt either commit in this same transaction or remain uncommitted.
func (*enforcementActivationPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryNotCommitted, nil
}

// enforcementActivationTimely revalidates activation inside Work. The
// admissions and the route observation were stamped by application clocks, so
// they are checked against those clocks; database time bounds the deadlines.
func enforcementActivationTimely(admission, issue *enforcementAdminEvidence, routeClock clock.Clock, route sso.DomainRouteBinding,
	owner organization.CredentialAuthorityObservation, databaseNow time.Time) bool {
	return routeClock != nil && admission.validAtDatabase(databaseNow) && issue.validAtDatabase(databaseNow) &&
		!routeClock.Now().Before(route.ObservedAt) && databaseNow.Before(providerLoginDeadline(route, owner))
}
