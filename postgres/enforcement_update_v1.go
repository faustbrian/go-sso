package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"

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
// conflict. Recovery never applies another transition. The lookup uses the
// owners' receipt QueryPolicy, which must authorize the administrator's own
// identity.sso.enforcement.update receipts; a policy that denies them makes
// every retry recompute, so drift then fails closed with a conflict.
func (s *EnforcementUpdateKeyedService) EnforcementUpdate(ctx context.Context, auth EnforcementAdminRequest, r sso.EnforcementUpdateRequest) (sso.EnforcementUpdateResult, error) {
	out, err := s.enforcementUpdateNative(ctx, auth, r)
	return out, sso.EnforcementUpdateV1Error(err)
}

// enforcementUpdateNative is EnforcementUpdate before its error is mapped onto the v1 variant.
func (s *EnforcementUpdateKeyedService) enforcementUpdateNative(ctx context.Context, auth EnforcementAdminRequest, r sso.EnforcementUpdateRequest) (sso.EnforcementUpdateResult, error) {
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
	correlation, err := enforcementV1Correlation(r, declared)
	if err != nil {
		return out, sso.ErrInvalidInput
	}
	// A retry of the same CommandID, key and request returns its journaled
	// outcome before any route, proof or MFA version is recomputed, so drift
	// between the attempts cannot turn a replay into a conflict.
	actor := admission.Actor()
	if journaled, found, err := s.journaledEnforcementUpdate(ctx, auth, admission, r.CommandID, required); err != nil {
		return out, enforcementV1Error(err)
	} else if found {
		return enforcementV1Disclose(journaled, actor, r, correlation, declared.domains)
	}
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
		if err == nil {
			return enforcementV1Disclose(receipt, actor, r, correlation, declared.domains)
		}
	}
	if err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) {
			return enforcementV1Unknown(receipt, actor, r, correlation)
		}
		return sso.EnforcementUpdateResult{}, enforcementV1Error(err)
	}
	return enforcementV1Disclose(receipt, actor, r, correlation, declared.domains)
}

// enforcementV1Unknown reports an unknown completion. It carries the receipt
// only when it passes the same ownership guard as a replay; otherwise it
// discloses nothing beyond the unknown class.
func enforcementV1Unknown(receipt identity.CommandResult, actor identity.UserID, r sso.EnforcementUpdateRequest, correlation string) (sso.EnforcementUpdateResult, error) {
	if !enforcementV1Owned(receipt.Binding, actor, r, correlation) {
		return sso.EnforcementUpdateResult{}, sso.EnforcementUpdateUnknownCompletionError{}
	}
	return sso.EnforcementUpdateResult{Completion: receipt}, sso.EnforcementUpdateUnknownCompletionError{}
}

func enforcementV1Owned(b identity.CommandBinding, actor identity.UserID, r sso.EnforcementUpdateRequest, correlation string) bool {
	return b.CommandID == r.CommandID && b.UserID == actor && identity.UserID(b.ActorID) == actor &&
		b.RecordID == string(r.OrganizationID) && b.CorrelationID == correlation
}

// enforcementV1Disclose returns a journaled or fresh receipt only when it is
// this caller's own command for this organization and its exact original
// request. Another administrator's or organization's command, or another key
// or request under the same CommandID, is a ConflictError that discloses no
// completion. A terminal NotCommitted command is a conflict too: retry with a
// new CommandID. A pending or unknown command is the v1 unknown completion.
func enforcementV1Disclose(receipt identity.CommandResult, actor identity.UserID, r sso.EnforcementUpdateRequest, correlation string, domains []string) (sso.EnforcementUpdateResult, error) {
	if !enforcementV1Owned(receipt.Binding, actor, r, correlation) {
		return sso.EnforcementUpdateResult{}, sso.ConflictError{}
	}
	switch receipt.Outcome {
	case identity.CommitOutcomeCommitted:
		return enforcementV1Result(receipt, r, domains)
	case identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict:
		return sso.EnforcementUpdateResult{}, sso.ConflictError{}
	case identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress:
		return sso.EnforcementUpdateResult{Completion: receipt}, sso.EnforcementUpdateUnknownCompletionError{}
	case identity.CommitOutcomeInvalid:
		return sso.EnforcementUpdateResult{}, sso.ErrUnavailable
	}
	return sso.EnforcementUpdateResult{}, sso.ErrUnavailable
}

// enforcementV1Correlation binds the idempotency key and the complete
// original request into the command correlation, so a journaled command can be
// matched to its exact original request without recomputing derived state.
func enforcementV1Correlation(r sso.EnforcementUpdateRequest, declared enforcementV1Declaration) (string, error) {
	key, err := r.IdempotencyKey.Digest(enforcementV1KeyLabel)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	write := func(parts ...string) {
		for _, part := range parts {
			_, _ = h.Write([]byte(strconv.Itoa(len(part))))
			_, _ = h.Write([]byte{':'})
			_, _ = h.Write([]byte(part))
		}
	}
	write("sso.enforcement.update.v1.correlation", string(key[:]), string(r.OrganizationID), strconv.FormatUint(r.ExpectedVersion, 10), r.Mode.Name())
	write(strconv.Itoa(len(declared.domains)))
	write(declared.domains...)
	specs := make([]string, 0, len(declared.exclusions))
	for _, e := range declared.exclusions {
		spec, err := e.Spec()
		if err != nil {
			return "", err
		}
		specs = append(specs, fmt.Sprintf("%q|%q|%q|%d|%q|%d|%d", spec.TenantID, spec.OrganizationID, spec.UserID, spec.PolicyVersion, spec.FactorID, spec.EnrollmentVersion, spec.FactorAuthorityVersion))
	}
	slices.Sort(specs)
	write(strconv.Itoa(len(specs)))
	write(specs...)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// journaledEnforcementUpdate reads the caller's journaled command by
// CommandID. A missing command, or one outside the caller's scope, is not
// found; a pending or unknown one is reconciled through recovery.
func (s *EnforcementUpdateKeyedService) journaledEnforcementUpdate(ctx context.Context, auth EnforcementAdminRequest, admission EnforcementAdminAdmission, command sso.CommandID, required bool) (identity.CommandResult, bool, error) {
	actor := admission.Actor()
	query := identity.RecoveryQuery{CommandID: command, TenantID: auth.TenantID, UserID: actor, ActorID: identity.ActorID(actor),
		ActorKind: authorization.SubjectUser, OperationID: enforcementAdminUpdate.OperationID, RecordID: string(auth.OrganizationID)}
	receipt, err := s.recoverEnforcementUpdate(ctx, auth, admission, query, required)
	return enforcementV1Lookup(receipt, err, command)
}

// enforcementV1Lookup classifies a journal lookup: missing, foreign-scope or
// denied is not found; an unknown command is the v1 unknown completion with no
// receipt; anything else is found when it names this exact command.
func enforcementV1Lookup(receipt identity.CommandResult, err error, command sso.CommandID) (identity.CommandResult, bool, error) {
	var forbidden identity.ForbiddenError
	if errors.As(err, &forbidden) || errors.Is(err, sso.ErrForbidden) {
		return identity.CommandResult{}, false, nil
	}
	var unknown identity.UnknownCommitError
	if errors.As(err, &unknown) {
		return identity.CommandResult{}, false, sso.EnforcementUpdateUnknownCompletionError{}
	}
	if err != nil {
		return receipt, true, err
	}
	return receipt, receipt.Binding.CommandID == command, nil
}

func (s *EnforcementUpdateKeyedService) recoverEnforcementUpdate(ctx context.Context, auth EnforcementAdminRequest, admission EnforcementAdminAdmission, query identity.RecoveryQuery, required bool) (identity.CommandResult, error) {
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.RequestKeys.Policy.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(auth.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(admission.Actor())},
		Action: authorization.Action(enforcementAdminUpdate.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(admission.Actor())},
	}}
	if required {
		return s.activation.Recover(ctx, query, caller)
	}
	return s.deactivation.Recover(ctx, query, caller)
}

func (s *EnforcementUpdateKeyedService) replayEnforcementUpdate(ctx context.Context, auth EnforcementAdminRequest, admission EnforcementAdminAdmission, receipt identity.CommandResult, required bool) (identity.CommandResult, error) {
	if receipt.Outcome == identity.CommitOutcomeCommitted {
		return receipt, nil
	}
	return s.recoverEnforcementUpdate(ctx, auth, admission, providerRecovery(receipt.Binding), required)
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
