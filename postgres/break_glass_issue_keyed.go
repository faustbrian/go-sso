package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

// BreakGlassIssueKeyedConfig opts an existing issuance owner into the kernel's
// immutable request-key mapping and abandoned-preparation fence. Install the
// native request-key, preparation and expiry migrations before enabling it.
// A distinct deployment namespace prevents collisions with other operations.
type BreakGlassIssueKeyedConfig struct {
	RequestKeys kernel.RequestKeyConfig
}

func (BreakGlassIssueKeyedConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.BreakGlassIssueKeyedConfig(redacted)"))
}
func (BreakGlassIssueKeyedConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassIssueKeyedConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// BreakGlassIssueKeyedRequest binds one original key to the exact organization,
// enforcement revision, recipient and reason. Retain all of them across retries.
// Authentication is always current ordinary password/TOTP cookie and stored
// CSRF custody; trusted transport independently enforces its exact Origin and
// rejects mixed credentials. The grant lifetime is at most fifteen minutes;
// ExpiresAt may only shorten it and callers cannot supply execution authority.
type BreakGlassIssueKeyedRequest struct {
	Authentication EnforcementAdminRequest
	PolicyVersion  uint64
	Recipient      identity.UserID
	Reason         string
	// ExpiresAt optionally shortens the grant; it is part of the original
	// request and must be preserved across retries.
	ExpiresAt time.Time
	Key       identity.IdempotencyKey
}

func (BreakGlassIssueKeyedRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.BreakGlassIssueKeyedRequest(redacted)"))
}
func (BreakGlassIssueKeyedRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassIssueKeyedRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// BreakGlassIssueKeyedResult retains the exact native receipt. Issue contains
// reveal-once custody only on the fresh acknowledged original commit; retries,
// conflicts, unknown outcomes and recovery never acquire a credential. Neither
// receipt nor metadata authenticates a recipient or starts recovery-session work.
type BreakGlassIssueKeyedResult struct {
	Receipt identity.CommandResult
	Issue   BreakGlassIssueResult
}

func (BreakGlassIssueKeyedResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.BreakGlassIssueKeyedResult(redacted)"))
}
func (BreakGlassIssueKeyedResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassIssueKeyedResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// BreakGlassIssueKeyedService borrows one configured native issue owner. It
// adds no journal, consume operation, session owner, HTTP behavior or goroutine.
// Its dependencies must outlive it and support concurrent bounded calls.
type BreakGlassIssueKeyedService struct {
	issue  *BreakGlassIssueService
	config BreakGlassIssueKeyedConfig
}

func (BreakGlassIssueKeyedService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.BreakGlassIssueKeyedService(redacted)"))
}
func (BreakGlassIssueKeyedService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassIssueKeyedService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewBreakGlassIssueKeyedService performs local validation only. The original
// owner's envelope, primary, policy and one-use issuer remain the sole owners.
// Selecting it does not change the existing direct CommandID API. Because it
// performs no I/O it cannot detect a missing request-key expiry migration;
// without that migration an exact retry of a committed issuance fails as
// unavailable, so install it before enabling the keyed owner.
func NewBreakGlassIssueKeyedService(issue *BreakGlassIssueService, config BreakGlassIssueKeyedConfig) (*BreakGlassIssueKeyedService, error) {
	if issue == nil || issue.admin == nil || issue.directory == nil || issue.config.Issuer == nil ||
		issue.config.Envelope == nil || issue.config.Coordinator.QueryPolicy == nil ||
		config.RequestKeys.Policy.PolicyVersion != issue.config.PolicyVersion ||
		issue.config.Coordinator.QueryPolicy.PolicyVersion != issue.config.PolicyVersion {
		return nil, sso.ErrInvalidInput
	}
	s := &BreakGlassIssueKeyedService{issue: issue, config: config}
	if _, err := s.coordinator(&breakGlassIssueKeyedOwner{FeatureExecutionContributor: &breakGlassIssuePhase{}, service: s}); err != nil {
		return nil, sso.ErrInvalidInput
	}
	return s, nil
}

// breakGlassIssueKeyedExpiry checks the requested expiry against the
// observed issuance instant, which the original issuance also uses. An exact
// retry after a shortened grant's expiry is refused here as well.
func breakGlassIssueKeyedExpiry(admission EnforcementAdminAdmission, r BreakGlassIssueKeyedRequest) error {
	if admission.state == nil {
		return sso.ErrForbidden
	}
	if _, err := r.operation().BreakGlassExpiry(admission.state.evaluated.UTC().Truncate(time.Second)); err != nil {
		return sso.ErrInvalidInput
	}
	return nil
}

func validateBreakGlassIssueKeyedRequest(r BreakGlassIssueKeyedRequest) error {
	return r.operation().Validate()
}

// NewBreakGlassIssueKeyedRequest binds the storage-neutral request to the
// native cookie/CSRF custody. The request's tenant and organization must equal
// the authenticated scope exactly; a mismatch returns ErrInvalidInput rather
// than selecting either scope. It performs no I/O or authorization.
func NewBreakGlassIssueKeyedRequest(auth EnforcementAdminRequest, r sso.BreakGlassIssueRequest) (BreakGlassIssueKeyedRequest, error) {
	if err := r.Validate(); err != nil || auth.TenantID != r.TenantID || auth.OrganizationID != r.OrganizationID {
		return BreakGlassIssueKeyedRequest{}, sso.ErrInvalidInput
	}
	return BreakGlassIssueKeyedRequest{Authentication: auth, PolicyVersion: r.PolicyVersion, Recipient: r.Recipient, Reason: r.Reason,
		ExpiresAt: r.ExpiresAt, Key: r.IdempotencyKey}, nil
}

// operation projects the keyed request onto the root operation contract.
func (r BreakGlassIssueKeyedRequest) operation() sso.BreakGlassIssueRequest {
	return sso.BreakGlassIssueRequest{TenantID: r.Authentication.TenantID, OrganizationID: r.Authentication.OrganizationID,
		PolicyVersion: r.PolicyVersion, Recipient: r.Recipient, Reason: r.Reason, ExpiresAt: r.ExpiresAt, IdempotencyKey: r.Key}
}

// Operation projects the native outcome onto the root result. Credential is
// set only when this result holds the fresh original reveal-once custody.
func (r BreakGlassIssueKeyedResult) Operation() sso.BreakGlassIssueResult {
	out := sso.BreakGlassIssueResult{Receipt: r.Receipt, AuditID: r.Issue.AuditID, ExpiresAt: r.Issue.ExpiresAt}
	if r.Issue.reveal != nil {
		out.Credential = r.Issue
	}
	return out
}

// Issue admits the actual current organization owner with exact permission,
// fresh password/TOTP and CSRF before mapping or disclosing an original outcome.
// Only the acknowledged new mapping winner can call the existing issuance
// owner, using that same original observation in Work and final commit checks.
// Matching retries observe/reconcile the original command, never prepare or
// decrypt its credential. An absent journal remains Unknown until the original
// preparation deadline; afterward only the kernel's permanent command-ID fence
// can establish NotCommitted. A new key is a distinct issuance, not recovery.
// Earlier deadlines win and panics disclose neither receipt nor credential.
func (s *BreakGlassIssueKeyedService) Issue(ctx context.Context, r BreakGlassIssueKeyedRequest) (BreakGlassIssueKeyedResult, error) {
	out, err := s.issueNative(ctx, r)
	return out, sso.BreakGlassIssueV1Error(err)
}

// issueNative is Issue before its error is mapped onto the v1 variant.
func (s *BreakGlassIssueKeyedService) issueNative(ctx context.Context, r BreakGlassIssueKeyedRequest) (out BreakGlassIssueKeyedResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = BreakGlassIssueKeyedResult{}, sso.ErrUnavailable
		}
	}()
	if ctx == nil || s == nil || s.issue == nil || s.issue.admin == nil || validateBreakGlassIssueKeyedRequest(r) != nil {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.issue.config.MaximumDuration)
	defer cancel()
	admission, err := s.observe(ctx, r)
	if err != nil {
		return out, err
	}
	intent, err := breakGlassIssueKeyedIntent(r, s.issue)
	if err != nil {
		return out, err
	}
	owner := &breakGlassIssueKeyedOwner{FeatureExecutionContributor: &breakGlassIssuePhase{}, service: s,
		request: r, actor: admission.Actor(), intent: intent, deadline: admission.state.until}
	coordinator, err := s.coordinator(owner)
	if err != nil {
		return out, sso.ErrUnavailable
	}
	scope := owner.scope()
	admissionDecision := s.decision(r, owner.actor, "identity.request-admission", scope.RouteID)
	// An exact retry of an already mapped key replays its original outcome even
	// after a shortened grant expired. Only an unmapped key checks the expiry
	// bound, before the key is mapped or consumed.
	_, existing, mapped, err := coordinator.ReadPreparedRequestKey(ctx, scope, r.Key, intent, admissionDecision, owner.registration(), owner)
	clear(existing)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if !mapped {
		if err := breakGlassIssueKeyedExpiry(admission, r); err != nil {
			return out, err
		}
	}
	prepared, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, r.Key, intent, admissionDecision, owner.registration(), owner)
	defer clear(wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	original, err := owner.RestoreRequestKey(ctx, prepared, wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	var issue BreakGlassIssueResult
	if owner.candidate == original {
		issue, err = s.issue.breakGlassIssue(ctx, BreakGlassIssueRequest{Authentication: r.Authentication, CommandID: original.CommandID,
			PolicyVersion: r.PolicyVersion, Recipient: r.Recipient, Reason: r.Reason, ExpiresAt: r.ExpiresAt}, original.CorrelationID, admission, &out.Receipt)
	} else {
		out.Receipt, err = coordinator.ExpirePreparedFeatureCommand(ctx, providerRecovery(original),
			s.decision(r, owner.actor, "identity.user", string(r.Recipient)), owner.registration(), owner)
	}
	if out.Receipt.Binding.CommandID == "" {
		if err == nil {
			return BreakGlassIssueKeyedResult{}, sso.ErrUnavailable
		}
		return BreakGlassIssueKeyedResult{}, providerError(ctx, err)
	}
	if _, disclosureErr := s.observe(ctx, r); disclosureErr != nil {
		return BreakGlassIssueKeyedResult{}, disclosureErr
	}
	return breakGlassIssueKeyedResult(r, original, out.Receipt, issue, providerError(ctx, err))
}

func (s *BreakGlassIssueKeyedService) observe(ctx context.Context, r BreakGlassIssueKeyedRequest) (EnforcementAdminAdmission, error) {
	return s.issue.admin.observe(ctx, r.Authentication, observeBreakGlassIssue, s.issue.config.Authorization.ObserveBreakGlassIssueAuthorization)
}

func (s *BreakGlassIssueKeyedService) coordinator(owner *breakGlassIssueKeyedOwner) (*kernel.Coordinator, error) {
	_, registry, err := s.issue.coordinator(owner)
	if err != nil {
		return nil, err
	}
	return kernel.NewCoordinatorWithRequestKeys(s.issue.pool, registry, s.issue.config.Coordinator, s.config.RequestKeys)
}

func (s *BreakGlassIssueKeyedService) decision(r BreakGlassIssueKeyedRequest, actor identity.UserID, kind, id string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.issue.config.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(r.Authentication.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)},
		Action: authorization.Action(kernel.SSOBreakGlassIssueOperation().OperationID), Resource: authorization.Resource{Type: authorization.ResourceType(kind), ID: authorization.ResourceID(id)},
	}}
}

func breakGlassIssueKeyedResult(r BreakGlassIssueKeyedRequest, original identity.CommandBinding, receipt identity.CommandResult, issue BreakGlassIssueResult, operationErr error) (BreakGlassIssueKeyedResult, error) {
	if receipt.Binding != original || receipt.Validate() != nil {
		return BreakGlassIssueKeyedResult{}, sso.ErrUnavailable
	}
	out := BreakGlassIssueKeyedResult{Receipt: receipt}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, operationErr
	}
	if receipt.Feature == nil || receipt.Feature.Operation != kernel.SSOBreakGlassIssueOperation() ||
		receipt.Feature.BeforeVersion != r.PolicyVersion || receipt.Feature.AfterVersion != r.PolicyVersion || receipt.AuditEventID == "" {
		return BreakGlassIssueKeyedResult{}, sso.ErrUnavailable
	}
	if operationErr != nil {
		return out, operationErr
	}
	if issue.reveal != nil {
		if issue.AuditID != receipt.AuditEventID || issue.ExpiresAt != issue.reveal.expiresAt {
			return BreakGlassIssueKeyedResult{}, sso.ErrUnavailable
		}
		out.Issue = issue
	} else {
		out.Issue.AuditID = receipt.AuditEventID
	}
	return out, nil
}
