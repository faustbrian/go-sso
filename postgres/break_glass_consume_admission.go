package postgres

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// BreakGlassConsumeObservationRequest borrows the original grant and isolated
// recovery-flow cookie. Tenant, organization, policy revision and HTTPS origin
// must come from trusted transport scope. No command, actor or recipient can be
// selected by this request, and none of its credentials may be retained.
type BreakGlassConsumeObservationRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	PolicyVersion  uint64
	Origin         string
	Proof          capability.Proof
	PreAuthID      identity.PreAuthTransactionID
	Cookie         session.Token
}

// BreakGlassConsumeObservation identifies only the authenticated original
// recipient for shared HTTP quota admission, until the earlier original grant
// or browser-flow expiry. It is not authorization, one-use custody, an ordinary
// session or permission to change enforcement. Consumption must authenticate
// again and perform its existing current checks in its protected Work.
type BreakGlassConsumeObservation struct {
	Recipient identity.UserID
	ExpiresAt time.Time
}

// ObserveBreakGlassConsume authenticates the exact scoped unused original
// grant, isolated browser cookie and active recipient on the primary. It does
// not allocate a command, reserve or consume anything, issue credentials,
// extend an original lifetime or invoke ordinary-user/issue authorization.
// The pool is borrowed; concurrent calls share only immutable configuration.
// Earlier context deadlines win, failures return no actor, and this result
// must never replace BreakGlassConsume's independent protected checks.
func (s *BreakGlassConsumeService) ObserveBreakGlassConsume(ctx context.Context, r BreakGlassConsumeObservationRequest) (out BreakGlassConsumeObservation, err error) {
	defer func() {
		if recover() != nil {
			out, err = BreakGlassConsumeObservation{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.directory == nil || ctx == nil || s.config.Issuer == nil ||
		s.config.Coordinator.QueryPolicy == nil || s.config.Coordinator.QueryPolicy.Clock == nil ||
		s.config.MaximumDuration <= 0 || !providerID(string(r.TenantID)) || !providerID(string(r.OrganizationID)) ||
		r.Origin != s.config.Origin || r.PolicyVersion == 0 || r.PolicyVersion == ^uint64(0) || r.Cookie == (session.Token{}) {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParsePreAuthTransactionID(string(r.PreAuthID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	original, err := s.readBreakGlassConsumeOriginal(ctx, r)
	if err != nil {
		return out, err
	}
	if err := ctx.Err(); err != nil {
		return out, providerError(ctx, err)
	}
	return original.observation(s.config.Coordinator.QueryPolicy.Clock.Now())
}

type breakGlassConsumeOriginal struct {
	issue         identity.CommandID
	proof         kernel.CapabilityPlan
	grantIssuedAt time.Time
	flow          session.PreAuthTransaction
	original      session.SSORecoveryPreAuthTransactionSpec
	key           session.DigestKey
	recipient     identity.UserStatusRecord
}

// Share only the existing authenticated read prefix. Command preparation and
// every one-use/commit check remain with the native consuming owner.
func (s *BreakGlassConsumeService) readBreakGlassConsumeOriginal(ctx context.Context, r BreakGlassConsumeObservationRequest) (out breakGlassConsumeOriginal, err error) {
	grant, issue, proof, err := s.config.Issuer.ReadSSOBreakGlassOrigin(ctx, s.pool, r.Proof, r.TenantID, string(r.OrganizationID), r.PolicyVersion)
	if err != nil {
		return out, providerError(ctx, err)
	}
	scope := breakGlassScope(grant, r.PolicyVersion)
	flow, err := sessionpg.ReadSSORecoveryPreAuth(ctx, s.pool.Raw(), s.config.Repository, r.TenantID, r.PreAuthID)
	if err != nil {
		return out, providerError(ctx, err)
	}
	original, key, err := s.checkBreakGlassConsumeFlow(r, scope, flow, s.config.Coordinator.QueryPolicy.Clock.Now())
	if err != nil {
		return out, err
	}
	recipient, err := s.directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: r.TenantID, UserID: scope.RecipientID})
	if errors.Is(err, identity.ErrUserAbsent) || err == nil && recipient.User.Status != identity.StatusActive {
		return out, sso.ErrForbidden
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	return breakGlassConsumeOriginal{issue: issue, proof: proof, grantIssuedAt: grant.Payload().IssuedAt,
		flow: flow, original: original, key: key, recipient: recipient}, nil
}

func (s *BreakGlassConsumeService) checkBreakGlassConsumeFlow(r BreakGlassConsumeObservationRequest, scope session.SSORecoveryPreAuthScope, flow session.PreAuthTransaction, now time.Time) (session.SSORecoveryPreAuthTransactionSpec, session.DigestKey, error) {
	original, err := flow.SSORecoveryBindings()
	if err != nil || original.Scope != scope || !s.matchesBrowserPolicy(original) ||
		original.Transaction.Binding.Intent.TenantID != r.TenantID || original.Transaction.Binding.ID != r.PreAuthID {
		return session.SSORecoveryPreAuthTransactionSpec{}, session.DigestKey{}, sso.ErrForbidden
	}
	key := s.config.BrowserLookupKeys[original.Transaction.Cookie.KeyVersion]
	digest, err := r.Cookie.SSORecoveryPreAuthDigest(key, original.Transaction.Binding, scope)
	if err != nil || flow.CheckSSORecovery(now, original.Transaction.Binding, scope, digest) != nil {
		return session.SSORecoveryPreAuthTransactionSpec{}, session.DigestKey{}, sso.ErrForbidden
	}
	return original, key, nil
}

func (r breakGlassConsumeOriginal) observation(now time.Time) (BreakGlassConsumeObservation, error) {
	flow := r.original.Transaction.Binding
	if r.recipient.User.ID != r.original.Scope.RecipientID || r.recipient.User.TenantID != flow.Intent.TenantID ||
		r.recipient.User.Status != identity.StatusActive || now.Before(r.grantIssuedAt) || now.Before(flow.IssuedAt) ||
		!now.Before(r.proof.ExpiresAt) || !now.Before(flow.ExpiresAt) {
		return BreakGlassConsumeObservation{}, sso.ErrForbidden
	}
	expires := r.proof.ExpiresAt
	if flow.ExpiresAt.Before(expires) {
		expires = flow.ExpiresAt
	}
	return BreakGlassConsumeObservation{Recipient: r.original.Scope.RecipientID, ExpiresAt: expires}, nil
}

func (BreakGlassConsumeObservationRequest) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sso.postgres.BreakGlassConsumeObservationRequest(redacted)")
}
func (BreakGlassConsumeObservationRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeObservationRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeObservationRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeObservationRequest(redacted)")
}
func (BreakGlassConsumeObservation) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sso.postgres.BreakGlassConsumeObservation(redacted)")
}
func (BreakGlassConsumeObservation) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeObservation) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeObservation) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeObservation(redacted)")
}
