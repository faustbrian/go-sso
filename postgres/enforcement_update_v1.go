package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// enforcementV1KeyLabel domain-separates the declared idempotency key before
// the kernel's keyed intent digest; the raw key is never persisted.
var enforcementV1KeyLabel = sha256.Sum256([]byte("sso.enforcement.update.v1.idempotency-key"))

// errEnforcementJournaled reports that a reservation found this exact command
// and intent already journaled, as opposed to a changed intent or a stale
// revision. It is still a conflict for callers that do not replay.
type errEnforcementJournaled struct{}

func (errEnforcementJournaled) Error() string        { return sso.ErrConflict.Error() }
func (errEnforcementJournaled) Is(target error) bool { return target == sso.ErrConflict }

// enforcementV1Declaration carries the v1 caller's declared, never trusted
// sets and its idempotency key. The zero value selects the native profiles,
// which declare nothing.
type enforcementV1Declaration struct {
	selected   bool
	key        identity.IdempotencyKey
	domains    []string
	exclusions []sso.RecoveryExclusion
}

// requireActivation compares the declared sets with what activation derives:
// exactly the routed domain and exactly the activating administrator's
// recovery exclusion for the successor revision.
func (d enforcementV1Declaration) requireActivation(tenant identity.TenantID, org organization.ID, successor uint64, owner enforcementRecoveryOwner, domain string) error {
	if !d.selected {
		return nil
	}
	derived, err := sso.NewRecoveryExclusion(sso.RecoveryExclusionSpec{TenantID: tenant, OrganizationID: org,
		UserID: owner.user, PolicyVersion: successor, FactorID: identity.CommandID(owner.totp),
		EnrollmentVersion: owner.enrollment, FactorAuthorityVersion: owner.authority})
	if err != nil {
		return sso.ErrUnavailable
	}
	if !sso.SameEnforcementDomains(d.domains, []string{domain}) || !sso.SameRecoveryExclusions(d.exclusions, []sso.RecoveryExclusion{derived}) {
		return sso.ConflictError{}
	}
	return nil
}

// requireDeactivation compares the declared exclusions with the derived empty
// set; the domain set is compared inside Work under the policy row lock.
func (d enforcementV1Declaration) requireDeactivation() error {
	if d.selected && len(d.exclusions) != 0 {
		return sso.ConflictError{}
	}
	return nil
}

// bind adds the declared idempotency key to the command intent, so the same
// command ID with another key is a conflict rather than a replay.
func (d enforcementV1Declaration) bind(fields []identity.FeatureField) ([]identity.FeatureField, error) {
	if !d.selected {
		return fields, nil
	}
	digest, err := d.key.Digest(enforcementV1KeyLabel)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	return append(fields, identity.FeatureField{Name: "sso.enforcement.idempotency-key",
		Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}), nil
}

// EnforcementUpdate runs the v1 identity.sso.enforcement.update operation over
// the native activation and deactivation owners, keyed by the request's
// CommandID. The tenant and authority come from the authenticated admin
// request, whose organization must equal the request's; admission runs before
// any domain routing, so an unauthorized caller learns nothing about routes.
//
// Required mode routes the single declared domain to its provider with the
// existing deterministic domain routing; more than one domain is an
// unsupported profile and returns ErrInvalidInput. Disabled mode compares the
// declared domains with the current revision's recorded set under the policy
// row lock. Every declared-set mismatch, a stale revision and the same
// CommandID with another key or intent return the same ConflictError, which
// never reveals which element differed. Learn the recorded set from the
// provider enforcement read.
//
// Retrying the same CommandID, key and intent returns the original
// Completion: a committed command replays its receipt, and a pending or
// unknown one is reconciled through recovery rather than reported as a
// conflict. Recovery never applies another transition.
func (s *EnforcementUpdateKeyedService) EnforcementUpdate(ctx context.Context, auth EnforcementAdminRequest, r sso.EnforcementUpdateRequest) (sso.EnforcementUpdateResult, error) {
	var out sso.EnforcementUpdateResult
	if ctx == nil || s == nil || s.activation == nil || s.deactivation == nil || r.Validate() != nil ||
		auth.OrganizationID != r.OrganizationID || !providerID(string(auth.TenantID)) {
		return out, sso.ErrInvalidInput
	}
	required := r.Mode.Name() == "required"
	declared := enforcementV1Declaration{selected: true, key: r.IdempotencyKey,
		domains: slices.Sorted(slices.Values(r.VerifiedDomains)), exclusions: slices.Clone(r.RecoveryExclusions)}
	if required && len(declared.domains) != 1 {
		return out, sso.ErrInvalidInput
	}
	admin := s.deactivation.admin
	if required {
		admin = s.activation.admin
	}
	if admin == nil {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, admin.maximum)
	defer cancel()
	admission, err := admin.Observe(ctx, auth)
	if err != nil {
		return out, err
	}
	correlation := string(r.CommandID)
	var receipt identity.CommandResult
	if required {
		route, routeErr := s.routeEnforcementDomain(ctx, auth, declared.domains[0])
		if routeErr != nil {
			return out, enforcementV1Error(routeErr)
		}
		var result EnforcementActivationResult
		result, err = s.activation.activate(ctx, EnforcementActivationRequest{Authentication: auth, CommandID: r.CommandID,
			ExpectedVersion: r.ExpectedVersion, Domain: declared.domains[0], Provider: route}, correlation, declared)
		receipt = result.Receipt
	} else {
		var result EnforcementDeactivationResult
		result, err = s.deactivation.deactivate(ctx, EnforcementDeactivationRequest{Authentication: auth, CommandID: r.CommandID,
			ExpectedVersion: r.ExpectedVersion, VerifiedDomains: declared.domains}, correlation, declared)
		receipt = result.Receipt
	}
	if err != nil && receipt.Binding.CommandID == r.CommandID && errors.As(err, new(errEnforcementJournaled)) {
		// The reservation found this exact command and intent already
		// journaled: replay a terminal receipt, reconcile anything else.
		receipt, err = s.replayEnforcementUpdate(ctx, auth, admission, receipt, required)
	}
	out.Completion = receipt
	if err != nil {
		return out, enforcementV1Error(err)
	}
	return enforcementV1Result(receipt, r, declared.domains)
}

func (s *EnforcementUpdateKeyedService) replayEnforcementUpdate(ctx context.Context, auth EnforcementAdminRequest, admission EnforcementAdminAdmission, receipt identity.CommandResult, required bool) (identity.CommandResult, error) {
	if receipt.Outcome == identity.CommitOutcomeCommitted {
		return receipt, nil
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.RequestKeys.Policy.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(auth.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(admission.Actor())},
		Action: authorization.Action(enforcementAdminUpdate.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(admission.Actor())},
	}}
	if required {
		return s.activation.Recover(ctx, providerRecovery(receipt.Binding), caller)
	}
	return s.deactivation.Recover(ctx, providerRecovery(receipt.Binding), caller)
}

func (s *EnforcementUpdateKeyedService) routeEnforcementDomain(ctx context.Context, auth EnforcementAdminRequest, domain string) (sso.ProviderID, error) {
	request, err := sso.NewDomainRouteRequest(auth.TenantID, domain, "")
	if err != nil {
		return "", sso.ErrInvalidInput
	}
	route, err := s.activation.provider.Route(ctx, request)
	if err != nil {
		return "", err
	}
	selected, err := route.Bindings()
	if err != nil || selected.Proof.Key.OrganizationID != auth.OrganizationID || selected.Proof.Key.Domain != domain {
		return "", sso.ErrForbidden
	}
	return selected.ProviderID, nil
}

// enforcementV1Result projects only a committed receipt of this exact
// command and transition; anything else returns its completion and an error.
func enforcementV1Result(receipt identity.CommandResult, r sso.EnforcementUpdateRequest, domains []string) (sso.EnforcementUpdateResult, error) {
	out := sso.EnforcementUpdateResult{Completion: receipt}
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.CommandID != r.CommandID || receipt.Feature == nil ||
		receipt.Feature.Operation != enforcementAdminUpdate || receipt.Feature.BeforeVersion != r.ExpectedVersion ||
		receipt.Feature.AfterVersion != r.ExpectedVersion+1 {
		return out, sso.ErrUnavailable
	}
	out.PolicyVersion, out.Mode, out.VerifiedDomains = receipt.Feature.AfterVersion, r.Mode.Name(), slices.Clone(domains)
	return out, nil
}

// enforcementV1Error folds every conflict, native or declared-set, into one
// byte-identical ConflictError; other classes pass through unchanged.
func enforcementV1Error(err error) error {
	var native identity.ConflictError
	if errors.As(err, &native) || errors.Is(err, sso.ErrConflict) {
		return sso.ConflictError{}
	}
	return err
}
