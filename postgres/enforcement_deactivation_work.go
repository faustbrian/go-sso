package postgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

// Ordinary deactivation uses the existing update contract, not the separate
// emergency operation. The coordinator owns transaction and receipt lifetime.
type enforcementDeactivationPhase struct {
	command   identity.Command
	lifecycle kernel.LifecyclePlan
	admin     *EnforcementAdminAdmissionService
	admission EnforcementAdminAdmission
	csrf      session.CSRFToken
	// domains is the sorted declared domain set bound in the command intent.
	domains []string
}

func (*enforcementDeactivationPhase) Descriptor() kernel.ContributorDescriptor {
	return enforcementAdminContributor
}

func (*enforcementDeactivationPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{enforcementAdminUpdate}
}

func (p *enforcementDeactivationPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: enforcementAdminUpdate}
	if p.admin == nil || p.admission.state == nil || command != p.command || plan.SubjectType != "organization" ||
		plan.Feature == nil || *plan.Feature != registration || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle ||
		p.lifecycle.EventType != enforcementActivationEvent || !validEnforcementDeactivationPredecessor(p.lifecycle.BeforeVersion) ||
		enforcementAdminUpdate.ValidateRecordVersions(p.lifecycle.BeforeVersion, p.lifecycle.AfterVersion) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func validEnforcementDeactivationPredecessor(version uint64) bool {
	return version > 0 && version < ^uint64(0)
}

func (p *enforcementDeactivationPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	binding, err := p.requireDeactivationAuthority(ctx, w, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	// This exact required-to-disabled CAS also clears every obsolete recovery
	// binding. Ordinary administration does not consume an emergency session.
	count, err := w.Exec(ctx, emergencyDisablePolicySQL, string(binding.TenantID), binding.RecordID,
		strconv.FormatUint(p.lifecycle.BeforeVersion, 10), strconv.FormatUint(p.lifecycle.AfterVersion, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	// The CAS above holds the policy row lock, so the recorded set of the
	// required revision cannot change before commit. Any mismatch, including a
	// revision with no recorded set, is the same conflict.
	recorded, err := readEnforcementPolicyDomains(ctx, w, binding.TenantID, binding.RecordID, p.lifecycle.BeforeVersion)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if len(recorded) == 0 || !sso.SameEnforcementDomains(p.domains, recorded) {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: enforcementAdminUpdate, BeforeVersion: p.lifecycle.BeforeVersion, AfterVersion: p.lifecycle.AfterVersion}, nil
}

func (p *enforcementDeactivationPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	binding, err := p.requireDeactivationAuthority(ctx, w, command)
	if err != nil {
		return err
	}
	if err := requireEmergencyDisabledRecord(ctx, w, binding, p.lifecycle.AfterVersion); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !p.admission.state.validAtDatabase(now) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *enforcementDeactivationPhase) requireDeactivationAuthority(ctx context.Context, w kernel.Work, command identity.Command) (identity.CommandBinding, error) {
	if ctx == nil || p.admin == nil || command != p.command {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	if err := p.admin.RequireForUpdate(ctx, w, p, command, p.admission, p.csrf); err != nil {
		return identity.CommandBinding{}, err
	}
	binding, _, lifecycle, err := w.FeatureScope(p)
	if err != nil || lifecycle != p.lifecycle {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	return binding, nil
}

// The policy and exact command receipt commit in one transaction. There is
// no independent external participant to repeat or reconcile.
func (*enforcementDeactivationPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryNotCommitted, nil
}
