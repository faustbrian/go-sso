package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// EmergencyEnforcementDisableRequest carries the original restricted cookie
// and its separate synchronizer. A trusted transport supplies the checked
// origin and rejects mixed credentials. Actor and recipient are not caller
// selectors; they come from the original durable recovery session.
type EmergencyEnforcementDisableRequest struct {
	TenantID        identity.TenantID
	OrganizationID  organization.ID
	ExpectedVersion uint64
	Origin          string
	SessionID       identity.CommandID
	CommandID       identity.CommandID
	Cookie          session.Token
	CSRF            session.CSRFToken
}

func (EmergencyEnforcementDisableRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sso.postgres.EmergencyEnforcementDisableRequest(redacted)"))
}

func (EmergencyEnforcementDisableRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (EmergencyEnforcementDisableRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type emergencyDisableAdmission struct {
	original  session.SSORecoverySession
	recipient identity.UserStatusRecord
}

func (s *BreakGlassConsumeService) observeEmergencyDisable(ctx context.Context, req EmergencyEnforcementDisableRequest) (emergencyDisableAdmission, error) {
	if s == nil || s.pool == nil || s.directory == nil || ctx == nil || !providerID(string(req.TenantID)) ||
		!providerID(string(req.OrganizationID)) || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return emergencyDisableAdmission{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(req.SessionID)); err != nil {
		return emergencyDisableAdmission{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(req.CommandID)); err != nil || req.CommandID == req.SessionID {
		return emergencyDisableAdmission{}, sso.ErrInvalidInput
	}
	if req.Origin != s.config.Origin {
		return emergencyDisableAdmission{}, sso.ErrForbidden
	}
	original, err := sessionpg.ReadSSORecoverySession(ctx, s.pool.Raw(), s.config.Repository, req.TenantID, req.SessionID)
	if err != nil {
		return emergencyDisableAdmission{}, providerError(ctx, err)
	}
	// Break-glass consume stamped the recovery session's IssuedAt with database
	// time, so its validity is checked on database time, not the application
	// clock, which may trail the database.
	var now time.Time
	if err := s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return emergencyDisableAdmission{}, providerError(ctx, err)
	}
	if err := requireEmergencyRecoveryCredential(now.UTC(), req, original, s.config.RecoveryLookupKey, s.config.RecoveryCSRFKey); err != nil {
		return emergencyDisableAdmission{}, err
	}
	record, err := original.Bindings()
	if err != nil || req.CommandID == record.ConsumeCommandID {
		return emergencyDisableAdmission{}, sso.ErrForbidden
	}
	recipient, err := s.directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: req.TenantID, UserID: record.RecipientID})
	if errors.Is(err, identity.ErrUserAbsent) || err == nil && recipient.User.Status != identity.StatusActive {
		return emergencyDisableAdmission{}, sso.ErrForbidden
	}
	if err != nil {
		return emergencyDisableAdmission{}, providerError(ctx, err)
	}
	return emergencyDisableAdmission{original: original, recipient: recipient}, nil
}

// The original record seals direction, scope, named human and deadline.
// A valid pair is not an ordinary principal or a substitute for primary Work
// admission; the same proof is compared again at the protected boundary.
func requireEmergencyRecoveryCredential(now time.Time, req EmergencyEnforcementDisableRequest, original session.SSORecoverySession, key session.DigestKey, csrfKey session.CSRFKey) error {
	b, err := original.Bindings()
	if err != nil || req.SessionID != b.SessionID ||
		!original.MatchesEnforcementDisable(now, req.TenantID, string(req.OrganizationID), b.RecipientID, req.ExpectedVersion, req.Origin, breakGlassRecoveryAudience) {
		return sso.ErrForbidden
	}
	digest, err := req.Cookie.Digest(key, string(req.TenantID))
	if err != nil || digest.KeyVersion != b.Lookup.KeyVersion || subtle.ConstantTimeCompare(digest.Sum[:], b.Lookup.Sum[:]) != 1 {
		return sso.ErrForbidden
	}
	scope := session.CSRFBinding{TenantID: b.TenantID, SessionID: string(b.SessionID), SessionVersion: 1}
	if b.CSRF.Check(scope, req.CSRF, csrfKey) != nil {
		return sso.ErrForbidden
	}
	return nil
}
