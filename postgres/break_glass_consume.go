package postgres

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"sync/atomic"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

const (
	breakGlassConsumeAudit     = "identity.sso.use_break_glass"
	breakGlassRecoveryAudience = "identity.sso.enforcement.disable"
)

// BreakGlassConsumeConfig selects explicitly migrated primary stores and the
// policy for initiating the scoped browser flow. BrowserLookupKeyVersion
// selects the active cookie key; BrowserLookupKeys retains original versions.
// RecoveryLookupKey is separate from them and from ordinary session keys.
// The configured service is the actor; the signed grant names the recipient.
// PolicyVersion is separate from the organization revision.
type BreakGlassConsumeConfig struct {
	Repository              sessionpg.Config
	Coordinator             kernel.CoordinatorConfig
	Issuer                  *capabilitypg.Issuer
	BrowserAuthorization    authorization.Service
	BrowserLookupKeys       map[uint32]session.DigestKey
	BrowserLookupKeyVersion uint32
	RecoveryLookupKey       session.DigestKey
	RecoveryCSRFKey         session.CSRFKey
	Origin                  string
	ActorID                 identity.ActorID
	PolicyID                string
	PolicyVersion           uint64
	MaximumDuration         time.Duration
}

// BreakGlassBeginRequest borrows an original proof and trusted HTTPS origin.
// CommandID is a server-owned browser-initiation id, not an authority claim.
type BreakGlassBeginRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	PolicyVersion  uint64
	Origin         string
	Proof          capability.Proof
	CommandID      identity.CommandID
}

// BreakGlassConsumeRequest must come from an origin-checked transport with
// one original browser cookie. The request cannot select an actor, recipient,
// recovery action, session ID, lifetime, audience or authorization policy.
type BreakGlassConsumeRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	PolicyVersion  uint64
	Origin         string
	Proof          capability.Proof
	CommandID      identity.CommandID
	PreAuthID      identity.PreAuthTransactionID
	Cookie         session.Token
}

// BreakGlassConsumeResult describes one confirmed fresh redemption. The two
// opaque credentials are disclosed together at most once across result copies.
// No method turns this result into an authenticated user's ordinary session.
type BreakGlassConsumeResult struct {
	AuditID   string
	SessionID identity.CommandID
	ExpiresAt time.Time
	delivery  *breakGlassRecoveryDelivery
}

type breakGlassRecoveryDelivery struct {
	claimed         atomic.Bool
	clock           clock.Clock
	maximum         time.Duration
	issued, expires time.Time
	auditID         string
	sessionID       identity.CommandID
	token           session.Token
	csrf            session.CSRFToken
}

// Reveal lends the recovery credential pair to the configured response owner.
// A failed, panicking or lost response is not a second reveal opportunity.
// Replay and recovery results never contain this delivery authority.
func (r BreakGlassConsumeResult) Reveal(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) (err error) {
	if ctx == nil || use == nil || r.delivery == nil || r.SessionID == "" || r.AuditID == "" ||
		r.SessionID != r.delivery.sessionID || r.AuditID != r.delivery.auditID || !r.ExpiresAt.Equal(r.delivery.expires) {
		return sso.ErrInvalidInput
	}
	d := r.delivery
	ctx, stop := context.WithTimeout(ctx, d.maximum)
	defer stop()
	defer func() {
		if recover() != nil {
			err = sso.ErrUnavailable
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := d.clock.Now()
	if now.Before(d.issued) || !now.Before(d.expires) {
		return sso.ErrForbidden
	}
	if !d.claimed.CompareAndSwap(false, true) {
		return sso.ErrConflict
	}
	if err := use(ctx, d.token, d.csrf); err != nil {
		return sso.ErrUnavailable
	}
	return ctx.Err()
}

// BreakGlassConsumeService owns native issue-to-redemption orchestration for
// one selected origin. It does not change enforcement or authenticate a user.
type BreakGlassConsumeService struct {
	pool      *database.Pool
	directory *kernel.Repository
	browser   *session.PreAuthIssuer
	config    BreakGlassConsumeConfig
}

// NewBreakGlassConsumeService validates configuration without opening a
// transaction, reading runtime credentials or issuing a session.
func NewBreakGlassConsumeService(pool *database.Pool, c BreakGlassConsumeConfig) (*BreakGlassConsumeService, error) {
	if c.Issuer == nil || c.BrowserAuthorization == nil || c.RecoveryLookupKey == (session.DigestKey{}) ||
		c.RecoveryCSRFKey.Version() == 0 || !validProviderLoginOrigin(c.Origin) ||
		!providerID(string(c.ActorID)) || !providerID(c.PolicyID) || c.PolicyVersion == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		len(c.BrowserLookupKeys) < 1 || len(c.BrowserLookupKeys) > 4 ||
		c.BrowserLookupKeyVersion == 0 || c.BrowserLookupKeys[c.BrowserLookupKeyVersion] == (session.DigestKey{}) ||
		c.Coordinator.QueryPolicy == nil || c.Coordinator.QueryPolicy.PolicyVersion != c.PolicyVersion {
		return nil, sso.ErrInvalidInput
	}
	for version, key := range c.BrowserLookupKeys {
		if version == 0 || key == (session.DigestKey{}) || key == c.RecoveryLookupKey {
			return nil, sso.ErrInvalidInput
		}
	}
	if _, err := sessionpg.NewRepository(pool, c.Repository); err != nil {
		return nil, sso.ErrInvalidInput
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.MaximumDuration})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	c.BrowserLookupKeys = maps.Clone(c.BrowserLookupKeys)
	query := *c.Coordinator.QueryPolicy
	c.Coordinator.QueryPolicy = &query
	if c.Coordinator.AdmissionPolicy != nil {
		admission := *c.Coordinator.AdmissionPolicy
		c.Coordinator.AdmissionPolicy = &admission
	}
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	browserCoordinator := c.Coordinator
	browserCoordinator.FinalAuthentication = nil
	executor, err := sessionpg.NewSSORecoveryPreAuthIssueExecutor(pool, sessionpg.PreAuthIssueExecutorConfig{
		Repository: c.Repository, Coordinator: browserCoordinator, Authorization: c.BrowserAuthorization, Clock: query.Clock,
		ActorID: c.ActorID, Action: session.SSORecoveryPreAuthAction, Origin: c.Origin, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion,
		AuditRetentionVersion: 1, Purpose: session.PreAuthSSORecovery,
	})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	browser, err := session.NewSSORecoveryPreAuthIssuer(executor, session.PreAuthIssuerConfig{
		ActorID: c.ActorID, Action: session.SSORecoveryPreAuthAction, Origin: c.Origin, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion,
		Clock: query.Clock, MaximumDuration: c.MaximumDuration, FlowTTL: 5 * time.Minute, TokenSize: 32,
		LookupKey: c.BrowserLookupKeys[c.BrowserLookupKeyVersion], Purpose: session.PreAuthSSORecovery,
	})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	s := &BreakGlassConsumeService{pool: pool, directory: directory, browser: browser, config: c}
	if _, _, err := s.consumeCoordinator(&breakGlassConsumePhase{owner: s}); err != nil {
		return nil, sso.ErrInvalidInput
	}
	return s, nil
}

// BeginBreakGlassRecovery authenticates the exact unused original grant and
// starts its isolated strict-cookie browser flow. It does not spend the grant,
// create a recovery session or imply the organization still admits redemption.
func (s *BreakGlassConsumeService) BeginBreakGlassRecovery(ctx context.Context, r BreakGlassBeginRequest) (out session.PreAuthIssueResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = session.PreAuthIssueResult{}, sso.ErrUnavailable
		}
	}()
	if !s.validBreakGlassRequest(ctx, r.TenantID, r.OrganizationID, r.PolicyVersion, r.Origin, r.CommandID) {
		return out, sso.ErrInvalidInput
	}
	ctx, stop := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer stop()
	grant, issue, _, err := s.config.Issuer.ReadSSOBreakGlassOrigin(ctx, s.pool, r.Proof, r.TenantID, string(r.OrganizationID), r.PolicyVersion)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if r.CommandID == issue {
		return out, sso.ErrForbidden
	}
	scope := breakGlassScope(grant, r.PolicyVersion)
	prepared, err := s.browser.PrepareSSORecovery(session.PreAuthPrepareInput{
		CommandID: r.CommandID, TenantID: r.TenantID, CorrelationID: string(r.CommandID),
	}, scope)
	if err != nil {
		return out, sso.ErrUnavailable
	}
	command, ok := prepared.Command()
	original, err := command.Record.SSORecoveryBindings()
	if !ok || err != nil || original.Scope != scope || !s.matchesBrowserPolicy(original) ||
		original.Transaction.Cookie.KeyVersion != s.config.BrowserLookupKeyVersion {
		return out, sso.ErrForbidden
	}
	return s.browser.Issue(ctx, prepared)
}

// BreakGlassConsume burns the original grant and scoped browser proof in one
// primary transaction with the restricted recovery session and use audit.
// A retry cannot mint a new credential from an existing or unknown outcome.
// A used grant is refused with sso.ErrForbidden, the same answer as a grant
// that was never issued, whether the retry reuses its command or starts a new
// one; the original outcome stays readable through RecoverBreakGlassConsume.
func (s *BreakGlassConsumeService) BreakGlassConsume(ctx context.Context, r BreakGlassConsumeRequest) (BreakGlassConsumeResult, error) {
	out, err := s.breakGlassConsumeNative(ctx, r)
	return out, sso.BreakGlassConsumeV1Error(err)
}

// breakGlassConsumeNative is BreakGlassConsume before its error is mapped onto the v1 variant.
func (s *BreakGlassConsumeService) breakGlassConsumeNative(ctx context.Context, r BreakGlassConsumeRequest) (out BreakGlassConsumeResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = BreakGlassConsumeResult{}, sso.ErrUnavailable
		}
	}()
	if !s.validBreakGlassRequest(ctx, r.TenantID, r.OrganizationID, r.PolicyVersion, r.Origin, r.CommandID) {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParsePreAuthTransactionID(string(r.PreAuthID)); err != nil || r.Cookie == (session.Token{}) {
		return out, sso.ErrInvalidInput
	}
	ctx, stop := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer stop()
	phase, err := s.prepareBreakGlassConsume(ctx, r)
	if err != nil {
		return out, err
	}
	result, err := s.commitBreakGlassConsume(ctx, phase)
	return s.breakGlassConsumeResult(ctx, phase, result, err)
}

func (s *BreakGlassConsumeService) breakGlassConsumeResult(ctx context.Context, phase *breakGlassConsumePhase, result identity.CommandResult, err error) (BreakGlassConsumeResult, error) {
	if result.Outcome == identity.CommitOutcomeUnknown {
		return BreakGlassConsumeResult{}, identity.UnknownCommitError{CommandID: phase.binding.CommandID}
	}
	if err != nil {
		return BreakGlassConsumeResult{}, err
	}
	if ctx.Err() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding != phase.binding || result.AuditEventID == "" || phase.effect.ExpiresAt.IsZero() {
		return BreakGlassConsumeResult{}, sso.ErrUnavailable
	}
	return BreakGlassConsumeResult{AuditID: result.AuditEventID, SessionID: phase.intent.SessionID, ExpiresAt: phase.effect.ExpiresAt,
		delivery: &breakGlassRecoveryDelivery{clock: s.config.Coordinator.QueryPolicy.Clock, maximum: s.config.MaximumDuration,
			issued: phase.effect.IssuedAt, expires: phase.effect.ExpiresAt, auditID: result.AuditEventID, sessionID: phase.intent.SessionID,
			token: phase.token, csrf: phase.csrf}}, nil
}

func (s *BreakGlassConsumeService) validBreakGlassRequest(ctx context.Context, tenant identity.TenantID, org organization.ID, version uint64, origin string, command identity.CommandID) bool {
	if s == nil || s.directory == nil || ctx == nil || origin != s.config.Origin || version == 0 || version == ^uint64(0) ||
		!providerID(string(tenant)) || !providerID(string(org)) {
		return false
	}
	_, err := identity.ParseCommandID(string(command))
	return err == nil
}

func breakGlassScope(grant capability.Grant, version uint64) session.SSORecoveryPreAuthScope {
	p := grant.Payload()
	return session.SSORecoveryPreAuthScope{OrganizationID: p.Resource, RecipientID: identity.UserID(p.Subject), PolicyVersion: version, CapabilityID: p.ID}
}

func (s *BreakGlassConsumeService) matchesBrowserPolicy(original session.SSORecoveryPreAuthTransactionSpec) bool {
	i := original.Transaction.Binding.Intent
	return i.Origin == s.config.Origin && i.PolicyID == s.config.PolicyID && i.PolicyVersion == s.config.PolicyVersion
}

func (s *BreakGlassConsumeService) prepareBreakGlassConsume(ctx context.Context, r BreakGlassConsumeRequest) (*breakGlassConsumePhase, error) {
	read, err := s.readBreakGlassConsumeOriginal(ctx, BreakGlassConsumeObservationRequest{TenantID: r.TenantID,
		OrganizationID: r.OrganizationID, PolicyVersion: r.PolicyVersion, Origin: r.Origin,
		Proof: r.Proof, PreAuthID: r.PreAuthID, Cookie: r.Cookie})
	if err != nil {
		return nil, err
	}
	scope := read.original.Scope
	sessionID, err := identity.NewCommandID()
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	op := kernel.SSOBreakGlassConsumeOperation()
	b := identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, UserID: scope.RecipientID,
		ActorID: s.config.ActorID, ActorKind: authorization.SubjectServiceAccount, RecordID: scope.OrganizationID,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion, CorrelationID: string(r.CommandID)}
	intent := kernel.SSOBreakGlassConsumeIntent{PolicyVersion: scope.PolicyVersion, IssuanceCommandID: read.issue,
		PreAuthID: r.PreAuthID, CapabilityID: scope.CapabilityID, SessionID: sessionID}
	fields, err := kernel.SSOBreakGlassConsumeFields(intent)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		return nil, providerError(ctx, err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return &breakGlassConsumePhase{owner: s, command: command, binding: b, intent: intent, proof: read.proof,
		grantIssuedAt: read.grantIssuedAt, flow: read.flow, original: read.original, cookie: r.Cookie, key: read.key,
		recipient: read.recipient, token: token, csrf: csrf}, nil
}

func (BreakGlassConsumeConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sso.postgres.BreakGlassConsumeConfig(redacted)")
}
func (BreakGlassConsumeService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sso.postgres.BreakGlassConsumeService(redacted)")
}
func (BreakGlassBeginRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sso.postgres.BreakGlassBeginRequest(redacted)")
}
func (BreakGlassConsumeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sso.postgres.BreakGlassConsumeRequest(redacted)")
}
func (BreakGlassConsumeResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sso.postgres.BreakGlassConsumeResult(redacted)")
}

func (BreakGlassConsumeConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassBeginRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassBeginRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (BreakGlassConsumeConfig) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeConfig(redacted)")
}
func (BreakGlassConsumeService) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeService(redacted)")
}
func (BreakGlassBeginRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassBeginRequest(redacted)")
}
func (BreakGlassConsumeRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeRequest(redacted)")
}
func (BreakGlassConsumeResult) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeResult(redacted)")
}
