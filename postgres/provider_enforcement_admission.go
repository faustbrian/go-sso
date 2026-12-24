package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

type enforcementAdminPurpose uint8

const (
	observeEnforcementUpdate enforcementAdminPurpose = iota + 1
	observeBreakGlassIssue
)

func (p enforcementAdminPurpose) action(role organization.Role) authorization.Action {
	switch p {
	case observeEnforcementUpdate:
		if role == organization.RoleOwner || role == organization.RoleAdministrator {
			return "org:sso-enforce"
		}
	case observeBreakGlassIssue:
		if role == organization.RoleOwner {
			return "org:sso-break-glass"
		}
	}
	return ""
}

// EnforcementUpdateAuthorization is the trusted owner of the exact policy
// decision, its conservative expiry, and the original actor epoch. A change
// invalidating the decision before that expiry must advance the existing
// primary authorization epoch. The callback is bounded and runs outside Work.
type EnforcementUpdateAuthorization interface {
	ObserveEnforcementUpdateAuthorization(context.Context, authorization.DecisionContext, uint64) (ProviderUpdateAuthorizationEvidence, error)
}

// EnforcementAdminAdmissionConfig selects the real password-MFA session
// profile on the same primary as organization membership. MaximumTOTPAge
// must be positive and at most five minutes. CSRFKeys are 1–4 distinct trusted
// versions; an observation uses only its stored key version.
type EnforcementAdminAdmissionConfig struct {
	Session                         sessionpg.SessionServiceConfig
	Authorization                   EnforcementUpdateAuthorization
	PolicyVersion                   uint64
	MaximumDuration, MaximumTOTPAge time.Duration
	CSRFKeys                        []session.CSRFKey
}

func (EnforcementAdminAdmissionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.EnforcementAdminAdmissionConfig(redacted)"))
}

func (EnforcementAdminAdmissionConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementAdminAdmissionConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementAdminRequest carries one original cookie and separate CSRF
// synchronizer. The trusted transport must reject mixed credentials and validate
// the exact origin before calling a browser mutation. Actor and factor are
// derived from the primary session, not accepted from the request.
type EnforcementAdminRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	Cookie         session.Token
	CSRF           session.CSRFToken
}

func (EnforcementAdminRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.EnforcementAdminRequest(redacted)"))
}

func (EnforcementAdminRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementAdminRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementAdminAdmission is an immutable, non-transferable observation.
// It is not permission to change SSO, begin recovery, or bypass sign-in. A
// protected command must independently fence the original authority in Work.
type EnforcementAdminAdmission struct{ state *enforcementAdminEvidence }

type enforcementAdminEvidence struct {
	owner        *EnforcementAdminAdmissionService
	purpose      enforcementAdminPurpose
	session      session.GetResult
	organization organization.CredentialAuthorityObservation
	evaluated    time.Time
	until        time.Time
}

func (e *enforcementAdminEvidence) validAt(now time.Time) bool {
	if e.purpose.action(e.organization.Actor.Role) == "" || now.Before(e.evaluated) || !now.Before(e.until) || e.session.ValidateAt(now) != nil {
		return false
	}
	q := organization.CredentialAuthorityQuery{TenantID: e.organization.TenantID, OrganizationID: e.organization.OrganizationID, ActorID: e.organization.Actor.UserID}
	return e.organization.Validate(q, now) == nil
}

// validAtDatabase revalidates the evidence inside Work. The session and the
// evaluation were stamped by the admitting application clock, so they are
// checked against that clock, never against database time: a database clock
// that trails the application clock would otherwise make the evidence look
// not yet evaluated. Database time still bounds the deadline.
func (e *enforcementAdminEvidence) validAtDatabase(databaseNow time.Time) bool {
	if e == nil || e.owner == nil || e.owner.clock == nil {
		return false
	}
	return e.validAt(e.owner.clock.Now()) && databaseNow.Before(e.until)
}

// Actor returns the authenticated actor at observation, or empty on zero.
// A nonempty result does not establish current permission.
func (a EnforcementAdminAdmission) Actor() identity.UserID {
	if a.state == nil {
		return ""
	}
	return a.state.organization.Actor.UserID
}

// ValidUntil returns the original exclusive observation deadline. It cannot
// be renewed by reusing this result. The zero value returns a zero time.
func (a EnforcementAdminAdmission) ValidUntil() time.Time {
	if a.state == nil {
		return time.Time{}
	}
	return a.state.until
}

func (EnforcementAdminAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.EnforcementAdminAdmission(redacted)"))
}

func (EnforcementAdminAdmission) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementAdminAdmission) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementAdminAdmissionService observes current native administrator
// authority without changing the policy, session or membership. It borrows the
// caller's pool and is safe for concurrent independent observations.
type EnforcementAdminAdmissionService struct {
	sessions     *session.SessionService
	organization *organizationpg.Repository
	sessionStore sessionpg.Config
	profile      sessionpg.IdentifierAdmissionConfig
	clock        clock.Clock
	authorize    EnforcementUpdateAuthorization
	policy       authorization.Revision
	maximum      time.Duration
	factorAge    time.Duration
	csrfKeys     map[uint32]session.CSRFKey
}

func (EnforcementAdminAdmissionService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.EnforcementAdminAdmissionService(redacted)"))
}

func (EnforcementAdminAdmissionService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementAdminAdmissionService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewEnforcementAdminAdmissionService opts in to a separate ordinary
// password-plus-TOTP cookie path. It performs no I/O or migration and does not
// add HTTP routes or change existing provider administration.
func NewEnforcementAdminAdmissionService(pool *database.Pool, c EnforcementAdminAdmissionConfig) (*EnforcementAdminAdmissionService, error) {
	if c.Authorization == nil {
		return nil, sso.ErrInvalidInput
	}
	owner := reflect.ValueOf(c.Authorization)
	if owner.Kind() == reflect.Pointer && owner.IsNil() {
		return nil, sso.ErrInvalidInput
	}
	return newEnforcementAdminAdmissionService(pool, c)
}

func newEnforcementAdminAdmissionService(pool *database.Pool, c EnforcementAdminAdmissionConfig) (*EnforcementAdminAdmissionService, error) {
	if pool == nil || pool.Raw() == nil || c.Session.Validation.Clock == nil || c.PolicyVersion == 0 ||
		c.MaximumDuration <= 0 || c.MaximumDuration > 5*time.Second || c.MaximumTOTPAge <= 0 || c.MaximumTOTPAge > 5*time.Minute ||
		len(c.CSRFKeys) == 0 || len(c.CSRFKeys) > 4 {
		return nil, sso.ErrInvalidInput
	}
	keys := make(map[uint32]session.CSRFKey, len(c.CSRFKeys))
	for _, key := range c.CSRFKeys {
		v := key.Version()
		if _, duplicate := keys[v]; v == 0 || duplicate {
			return nil, sso.ErrInvalidInput
		}
		keys[v] = key
	}
	sessions, err := sessionpg.NewMFAPasswordSessionService(pool, c.Session)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	// observe validates the organization observation on the session clock, so it
	// observes on that clock.
	organizations, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: c.MaximumDuration, Clock: c.Session.Validation.Clock})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	return &EnforcementAdminAdmissionService{
		sessions: sessions, organization: organizations, sessionStore: c.Session.Repository, profile: c.Session.Profile,
		clock: c.Session.Validation.Clock, authorize: c.Authorization,
		policy: authorization.Revision(c.PolicyVersion), maximum: c.MaximumDuration, factorAge: c.MaximumTOTPAge, csrfKeys: keys,
	}, nil
}

// Observe authenticates an ordinary password/TOTP cookie on the primary,
// checks its exact synchronizer and named organization membership, and obtains
// a fresh org:sso-enforce decision. Each authoritative deadline retains its
// original anchor. There is no cache, session refresh or durable effect.
func (s *EnforcementAdminAdmissionService) Observe(ctx context.Context, r EnforcementAdminRequest) (EnforcementAdminAdmission, error) {
	if s == nil || s.authorize == nil {
		return EnforcementAdminAdmission{}, sso.ErrInvalidInput
	}
	return s.observe(ctx, r, observeEnforcementUpdate, s.authorize.ObserveEnforcementUpdateAuthorization)
}

func (s *EnforcementAdminAdmissionService) observe(ctx context.Context, r EnforcementAdminRequest, purpose enforcementAdminPurpose, authorize func(context.Context, authorization.DecisionContext, uint64) (ProviderUpdateAuthorizationEvidence, error)) (out EnforcementAdminAdmission, err error) {
	defer func() {
		if recover() != nil {
			out, err = EnforcementAdminAdmission{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.sessions == nil || ctx == nil || authorize == nil || !providerID(string(r.TenantID)) || !providerID(string(r.OrganizationID)) {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.maximum)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	started := s.clock.Now()
	if started.IsZero() {
		return out, sso.ErrUnavailable
	}
	credential, err := session.NewCredential(session.CredentialCookie, r.Cookie)
	if err != nil {
		return out, sso.ErrForbidden
	}
	read, err := s.sessions.Get(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential})
	if err != nil {
		return out, storeError(ctx, err)
	}
	record := read.Session
	bound, bindErr := record.Bindings()
	factor, factorErr := record.MFAAuthentication().Bindings()
	if read.ValidateAt(s.clock.Now()) != nil || bindErr != nil || factorErr != nil || factor.Method != "totp" || bound.TenantID != r.TenantID {
		return out, sso.ErrForbidden
	}
	authority, err := bound.Authority.Bindings()
	if err != nil || authority.Organization.Present || authority.Authorization.Version == 0 {
		return out, sso.ErrForbidden
	}
	state := record.CSRFState()
	synchronizer, err := state.Bindings()
	if err != nil {
		return out, sso.ErrForbidden
	}
	scope := session.CSRFBinding{TenantID: bound.TenantID, SessionID: bound.SessionID, SessionVersion: bound.Version}
	key, ok := s.csrfKeys[synchronizer.KeyVersion]
	if !ok || state.Check(scope, r.CSRF, key) != nil {
		return out, sso.ErrForbidden
	}
	query := organization.CredentialAuthorityQuery{TenantID: r.TenantID, OrganizationID: r.OrganizationID, ActorID: bound.UserID}
	member, err := s.organization.ObserveCredentialAuthority(ctx, query)
	if err != nil {
		if errors.Is(err, organization.ErrForbidden) {
			return out, sso.ErrForbidden
		}
		return out, storeError(ctx, err)
	}
	evaluated := s.clock.Now()
	action := purpose.action(member.Actor.Role)
	if !enforcementSessionTimely(record, factor, s.factorAge, started, evaluated) ||
		read.ValidateAt(evaluated) != nil || member.Validate(query, evaluated) != nil || action == "" {
		return out, sso.ErrForbidden
	}
	remember, err := bound.Remember.Bindings()
	if err != nil {
		return out, sso.ErrForbidden
	}
	until := enforcementAdmissionDeadline(evaluated, started.Add(20*time.Second), member.ValidUntil, read.ValidUntil(),
		bound.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(s.factorAge))
	if until.IsZero() {
		return out, sso.ErrForbidden
	}
	want := authorization.DecisionContext{PolicyRevision: s.policy, Request: authorization.Request{
		Tenant: authorization.TenantID(r.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(bound.UserID)},
		Action: action, Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(r.OrganizationID)},
		Environment: authorization.Environment{Time: evaluated},
	}}
	policy, err := authorize(ctx, want.Clone(), authority.Authorization.Version)
	if err != nil {
		return out, storeError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if !validEnforcementPolicyEvidence(want, authority.Authorization.Version, policy) {
		return out, sso.ErrForbidden
	}
	claim := enforcementAdminEvidence{owner: s, purpose: purpose, session: read, organization: member, evaluated: evaluated, until: enforcementAdmissionDeadline(evaluated, until, policy.ValidUntil)}
	if !claim.validAt(s.clock.Now()) {
		return out, sso.ErrForbidden
	}
	return EnforcementAdminAdmission{state: &claim}, nil
}

func validEnforcementPolicyEvidence(want authorization.DecisionContext, epoch uint64, evidence ProviderUpdateAuthorizationEvidence) bool {
	return epoch != 0 && want.PolicyRevision != 0 && !want.Request.Environment.Time.IsZero() &&
		reflect.DeepEqual(evidence.Context, want) && evidence.Decision.Outcome == authorization.Allow &&
		evidence.Decision.Revision == want.PolicyRevision && evidence.ActorAuthorizationVersion == epoch &&
		evidence.ValidUntil.After(want.Request.Environment.Time)
}

func enforcementAdmissionDeadline(anchor time.Time, deadlines ...time.Time) time.Time {
	var earliest time.Time
	if anchor.IsZero() {
		return earliest
	}
	for _, d := range deadlines {
		if d.IsZero() || !d.After(anchor) {
			return time.Time{}
		}
		if earliest.IsZero() || d.Before(earliest) {
			earliest = d
		}
	}
	return earliest
}

// enforcementSessionTimely judges a password and TOTP session on the
// application clock at evaluated, after the admission started at started on
// that clock. It takes the whole factor, so its VerifiedAt cannot be passed
// in place of started. The session's stamps and the factor's VerifiedAt may
// come from database time, so each is accepted up to
// identity.MaximumStampLead ahead of evaluated. The session's expiry and
// freshness, and the factor's age limit factorAge, are all judged at the
// latest of evaluated, those stamps and VerifiedAt.
func enforcementSessionTimely(record session.Session, factor session.MFAAuthenticationSpec, factorAge time.Duration, started, evaluated time.Time) bool {
	if evaluated.Before(started) {
		return false
	}
	at, err := identity.DeadlineInstant(evaluated, factor.VerifiedAt)
	if err != nil {
		return false
	}
	stamps, err := record.DeadlineInstant(evaluated)
	if err != nil {
		return false
	}
	if at.Before(stamps) {
		at = stamps
	}
	if !at.Before(factor.VerifiedAt.Add(factorAge)) {
		return false
	}
	primary, err := record.Lifetime(at)
	return err == nil && primary.Fresh
}
