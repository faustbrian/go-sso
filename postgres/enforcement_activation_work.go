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
	command   identity.Command
	lifecycle kernel.LifecyclePlan
	admin     *EnforcementAdminAdmissionService
	admission EnforcementAdminAdmission
	csrf      session.CSRFToken
	// routes are the observed provider routes in canonical domain order, one
	// per domain bound in the command intent.
	routes      []enforcementActivationRoute
	recovery    enforcementRecoveryReadiness
	recoverable enforcementRecoveryOwner
	// domains are the routed verified domains, sorted and unique; they are
	// recorded as the successor revision's enforcement domain set.
	domains []string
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
	if err := stageEnforcementActivation(ctx, w, binding, p.lifecycle, p.recoverable, p.domains); err != nil {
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
	// Lockout safety: every declared domain must keep a working sign-in path
	// through its route's provider, so each route is checked on its own. The
	// first route locks the organization authority that fences every domain
	// proof; each later route must have observed that same authority.
	if len(p.routes) == 0 {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	first := p.routes[0]
	if err := first.readiness.require(ctx, w, p, command, first.provider); err != nil {
		return identity.CommandBinding{}, err
	}
	for _, route := range p.routes[1:] {
		if !sameEnforcementAuthority(first, route) {
			return identity.CommandBinding{}, identity.ForbiddenError{}
		}
		if err := route.readiness.requireAuthorityBinding(w, p); err != nil {
			return identity.CommandBinding{}, err
		}
		if err := route.readiness.requireSigninRoute(ctx, w, p, route.provider); err != nil {
			return identity.CommandBinding{}, err
		}
	}
	binding, _, lifecycle, err := w.FeatureScope(p)
	if err != nil || lifecycle != p.lifecycle || binding.UserID != p.recoverable.user {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	return binding, nil
}

func (p *enforcementActivationPhase) requireUsableSuccessor(ctx context.Context, w kernel.Work, binding identity.CommandBinding) error {
	if err := requireEnforcementActivationRecord(ctx, w, binding, p.lifecycle.AfterVersion, p.recoverable, p.domains); err != nil {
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
	if len(p.routes) == 0 {
		return identity.ForbiddenError{}
	}
	for _, route := range p.routes {
		if route.readiness.owner == nil || !enforcementActivationTimely(p.admission.state, p.recovery.issue.state,
			route.readiness.owner.config.Clock, route.selected, route.readiness.authority.organization, now) {
			return identity.ForbiddenError{}
		}
	}
	return nil
}

// sameEnforcementAuthority reports whether a later route observed exactly the
// organization authority the first route locked, which fences its domain proof.
func sameEnforcementAuthority(first, later enforcementActivationRoute) bool {
	a, b := first.readiness.authority.organization, later.readiness.authority.organization
	return a.TenantID == b.TenantID && a.OrganizationID == b.OrganizationID && a.Version == b.Version && a.CredentialVersion == b.CredentialVersion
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
