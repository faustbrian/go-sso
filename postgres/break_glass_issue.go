package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

const breakGlassIssueAudit = "identity.sso.issue_break_glass"

// BreakGlassIssueAuthorization owns the bounded org:sso-break-glass decision.
// Early invalidation must advance the original actor's primary authorization
// epoch. The callback runs before Work; it cannot extend native custody.
type BreakGlassIssueAuthorization interface {
	ObserveBreakGlassIssueAuthorization(context.Context, authorization.DecisionContext, uint64) (ProviderUpdateAuthorizationEvidence, error)
}

// BreakGlassIssueConfig selects the native password/TOTP, policy, audit and
// dedicated capability owners on the same pool. Install their existing
// migrations and ProviderEnforcementMigrationSource before enabling it.
type BreakGlassIssueConfig struct {
	Session                         sessionpg.SessionServiceConfig
	Authorization                   BreakGlassIssueAuthorization
	PolicyID                        string
	PolicyVersion                   uint64
	MaximumDuration, MaximumTOTPAge time.Duration
	CSRFKeys                        []session.CSRFKey
	Coordinator                     kernel.CoordinatorConfig
	Issuer                          *capabilitypg.Issuer
	Envelope                        *envelope.Service
	KeyReference                    string
	ReasonCommitmentKey             [32]byte
}

func (BreakGlassIssueConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.BreakGlassIssueConfig(redacted)"))
}
func (BreakGlassIssueConfig) MarshalJSON() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }
func (BreakGlassIssueConfig) MarshalText() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }

// BreakGlassIssueRequest binds the original command ID, named active
// recipient, expected enforcement revision and a protected reason. Reuse the
// ID to reconcile ambiguity; do not substitute a new ID for an unknown outcome.
// The browser caller separately verifies that the request came from its exact
// trusted origin before providing the cookie and synchronizer.
type BreakGlassIssueRequest struct {
	Authentication EnforcementAdminRequest
	CommandID      identity.CommandID
	PolicyVersion  uint64
	Recipient      identity.UserID
	Reason         string
	// ExpiresAt optionally shortens the grant; see sso.BreakGlassIssueRequest.
	// Zero is the full fifteen minutes.
	ExpiresAt time.Time
}

func (BreakGlassIssueRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.BreakGlassIssueRequest(redacted)"))
}
func (BreakGlassIssueRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassIssueRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// BreakGlassIssueResult exposes safe commit metadata and, only for the original
// acknowledged commit, privately carries one reveal. Copies share that custody;
// it is never serialized. An error from Reveal never restores disclosure.
type BreakGlassIssueResult struct {
	AuditID   string
	ExpiresAt time.Time
	reveal    *breakGlassDisclosure
}

type breakGlassDisclosure struct {
	used      atomic.Bool
	issuedAt  time.Time
	expiresAt time.Time
	maximum   time.Duration
	clock     clock.Clock
	envelope  *envelope.Service
	context   envelope.Context
	sealed    envelope.Envelope
}

func (BreakGlassIssueResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.BreakGlassIssueResult(redacted)"))
}
func (BreakGlassIssueResult) MarshalJSON() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }
func (BreakGlassIssueResult) MarshalText() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }

// Reveal gives a synchronous callback one borrow of the exact original
// credential. It does not authenticate, retry delivery, or consume the grant.
// The callback owns any copies that it transmits or retains.
func (r BreakGlassIssueResult) Reveal(ctx context.Context, use func(context.Context, []byte) error) (err error) {
	defer func() {
		if recover() != nil {
			err = sso.ErrUnavailable
		}
	}()
	if ctx == nil || use == nil {
		return sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	d := r.reveal
	if d == nil || !d.live() || !d.used.CompareAndSwap(false, true) {
		return sso.ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, d.maximum)
	defer cancel()
	plain, err := d.envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: d.sealed, Context: d.context})
	defer clear(plain[:cap(plain)])
	d.sealed = envelope.Envelope{}
	if err != nil || len(plain) == 0 || len(plain) > 4096 || ctx.Err() != nil || !d.live() {
		return sso.ErrUnavailable
	}
	if err := use(ctx, plain); err != nil {
		return sso.ErrUnavailable
	}
	return nil
}

func (d *breakGlassDisclosure) live() bool {
	at := d.clock.Now()
	return !at.IsZero() && !at.Before(d.issuedAt) && at.Before(d.expiresAt)
}

// BreakGlassIssueService is native issue only. It cannot consume the grant or
// change policy; install it explicitly in the supported deployment profile.
type BreakGlassIssueService struct {
	pool      *database.Pool
	config    BreakGlassIssueConfig
	admin     *EnforcementAdminAdmissionService
	directory *kernel.Repository
}

func (BreakGlassIssueService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.BreakGlassIssueService(redacted)"))
}
func (BreakGlassIssueService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassIssueService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewBreakGlassIssueService performs bounded local configuration validation.
func NewBreakGlassIssueService(pool *database.Pool, config BreakGlassIssueConfig) (*BreakGlassIssueService, error) {
	if config.Authorization == nil || config.Issuer == nil || config.Envelope == nil || !providerID(config.KeyReference) ||
		!providerID(config.PolicyID) || config.ReasonCommitmentKey == ([32]byte{}) ||
		config.Coordinator.QueryPolicy == nil || config.Coordinator.QueryPolicy.PolicyVersion != config.PolicyVersion {
		return nil, sso.ErrInvalidInput
	}
	owner := reflect.ValueOf(config.Authorization)
	if owner.Kind() == reflect.Pointer && owner.IsNil() {
		return nil, sso.ErrInvalidInput
	}
	admin, err := newEnforcementAdminAdmissionService(pool, EnforcementAdminAdmissionConfig{
		Session: config.Session, PolicyVersion: config.PolicyVersion, MaximumDuration: config.MaximumDuration,
		MaximumTOTPAge: config.MaximumTOTPAge, CSRFKeys: config.CSRFKeys,
	})
	if err != nil {
		return nil, err
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: config.MaximumDuration})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	query := *config.Coordinator.QueryPolicy
	config.Coordinator.QueryPolicy = &query
	if config.Coordinator.AdmissionPolicy != nil {
		admission := *config.Coordinator.AdmissionPolicy
		config.Coordinator.AdmissionPolicy = &admission
	}
	keys := make(map[uint32][32]byte, len(config.Coordinator.RetainedFingerprintKeys))
	for version, key := range config.Coordinator.RetainedFingerprintKeys {
		keys[version] = key
	}
	config.Coordinator.RetainedFingerprintKeys = keys
	service := &BreakGlassIssueService{pool: pool, config: config, admin: admin, directory: directory}
	if _, _, err := service.coordinator(&breakGlassIssuePhase{}); err != nil {
		return nil, sso.ErrInvalidInput
	}
	return service, nil
}

// BreakGlassIssue approves only the real current organization owner with
// fresh password/TOTP and exact CSRF plus a separate policy Allow. It commits
// the one-use grant, at most fifteen minutes long and shortened by ExpiresAt,
// and the issue audit together, with no policy or session effect. Replay and uncertain commits return no credential.
func (s *BreakGlassIssueService) BreakGlassIssue(ctx context.Context, r BreakGlassIssueRequest) (BreakGlassIssueResult, error) {
	out, err := s.breakGlassIssueNative(ctx, r)
	return out, sso.BreakGlassIssueV1Error(err)
}

// breakGlassIssueNative is BreakGlassIssue before its error is mapped onto the v1 variant.
func (s *BreakGlassIssueService) breakGlassIssueNative(ctx context.Context, r BreakGlassIssueRequest) (out BreakGlassIssueResult, err error) {
	return s.breakGlassIssue(ctx, r, string(r.CommandID), EnforcementAdminAdmission{}, nil)
}

// The keyed owner supplies its original observation and authenticated
// correlation. Direct callers retain their existing admission and correlation.
func (s *BreakGlassIssueService) breakGlassIssue(ctx context.Context, r BreakGlassIssueRequest, correlation string, original EnforcementAdminAdmission, receipt *identity.CommandResult) (out BreakGlassIssueResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = BreakGlassIssueResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.admin == nil || ctx == nil || r.PolicyVersion == 0 || r.PolicyVersion == ^uint64(0) ||
		!sso.ValidBreakGlassRecipient(r.Recipient) || !validBreakGlassIssueReason(r.Reason) {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	observation := original
	if observation.state == nil {
		observation, err = s.admin.observe(ctx, r.Authentication, observeBreakGlassIssue, s.config.Authorization.ObserveBreakGlassIssueAuthorization)
		if err != nil {
			return out, err
		}
	} else if observation.state.owner != s.admin || observation.state.purpose != observeBreakGlassIssue || !observation.state.validAt(s.admin.clock.Now()) {
		return out, sso.ErrForbidden
	}
	claim := observation.state
	tenant := r.Authentication.TenantID
	recipient, err := s.directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: tenant, UserID: r.Recipient})
	if errors.Is(err, identity.ErrUserAbsent) || err == nil && recipient.User.Status != identity.StatusActive {
		return out, sso.ErrForbidden
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	op := kernel.SSOBreakGlassIssueOperation()
	b := identity.CommandBinding{CommandID: r.CommandID, TenantID: tenant, UserID: r.Recipient,
		ActorID: identity.ActorID(observation.Actor()), ActorKind: authorization.SubjectUser, RecordID: string(r.Authentication.OrganizationID),
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion, CorrelationID: correlation}
	digest := providerLoginPayloadMAC(s.config.ReasonCommitmentKey, 1, "identity.sso.break-glass.reason.v1",
		[]byte(tenant), []byte(b.ActorID), []byte(b.UserID), []byte(b.RecordID), []byte(b.CommandID),
		[]byte(strconv.FormatUint(recipient.AuthorityVersion, 10)), []byte(r.Reason))
	issuedAt := claim.evaluated.UTC().Truncate(time.Second)
	expires, err := sso.BreakGlassIssueRequest{ExpiresAt: r.ExpiresAt}.BreakGlassExpiry(issuedAt)
	if err != nil {
		return out, sso.ErrInvalidInput
	}
	intent := kernel.SSOBreakGlassIssueIntent{PolicyVersion: r.PolicyVersion, IssuedAt: issuedAt, ReasonDigest: digest, ExpiresAt: r.ExpiresAt}
	fields, err := kernel.SSOBreakGlassIssueFields(intent)
	if err != nil {
		return out, providerError(ctx, err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		return out, providerError(ctx, err)
	}
	issued, err := s.config.Issuer.PrepareSSOBreakGlassUntil(ctx, b, intent.PolicyVersion, intent.IssuedAt, expires)
	if err != nil {
		return out, providerError(ctx, err)
	}
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/break-glass", "command": string(b.CommandID), "binding": hex.EncodeToString(digest[:])})
	if err != nil {
		return out, sso.ErrUnavailable
	}
	var sealed envelope.Envelope
	if err := issued.TransferForDelivery(ctx, 0, func(ctx context.Context, proof []byte) error {
		if len(proof) == 0 || len(proof) > 4096 {
			return sso.ErrUnavailable
		}
		var err error
		sealed, err = s.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: proof, KeyReference: s.config.KeyReference, Context: aad})
		return err
	}); err != nil {
		return out, sso.ErrUnavailable
	}
	phase := &breakGlassIssuePhase{admin: s.admin, admission: claim, csrf: r.Authentication.CSRF, recipient: recipient,
		intent: intent, command: command, issuer: s.config.Issuer, prepared: issued}
	result, err := s.commitIssue(ctx, phase, b, op)
	if receipt != nil {
		*receipt = result
	}
	if result.Outcome == identity.CommitOutcomeUnknown {
		return out, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	if err != nil {
		return out, err
	}
	return BreakGlassIssueResult{AuditID: result.AuditEventID, ExpiresAt: expires, reveal: &breakGlassDisclosure{
		issuedAt: intent.IssuedAt, expiresAt: expires, maximum: s.config.MaximumDuration,
		clock: s.admin.clock, envelope: s.config.Envelope, context: aad, sealed: sealed,
	}}, nil
}

func validBreakGlassIssueReason(reason string) bool {
	return sso.ValidateBreakGlassReason(reason) == nil
}

// BreakGlassIssueResult is the native reveal-once root credential.
var _ sso.BreakGlassCredential = BreakGlassIssueResult{}

func (s *BreakGlassIssueService) coordinator(phase kernel.FeatureExecutionContributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, audits, phase, s.config.Issuer})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.config.Coordinator)
	return coordinator, registry, err
}

func (s *BreakGlassIssueService) commitIssue(ctx context.Context, phase *breakGlassIssuePhase, b identity.CommandBinding, op identity.FeatureOperation) (identity.CommandResult, error) {
	coordinator, registry, err := s.coordinator(phase)
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	issuerPlan, err := phase.prepared.Plan()
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: phase.intent.IssuedAt, Action: breakGlassIssueAudit,
		Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: "organization", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "organization", "aggregate.id": b.RecordID,
			"aggregate.before_version": "0", "aggregate.after_version": "0", "retention.class": "protected"}})
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "organization", seed)
	if err != nil {
		return identity.CommandResult{}, providerError(ctx, err)
	}
	plan, err := coordinator.PrepareCommandPlan(b, phase.command, kernel.CommandPlan{Contributors: registry.Descriptors(),
		SubjectType: "organization", Feature: &kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: op}, CapabilityIssuance: &issuerPlan,
		Audits: []kernel.AuditPlan{{EventType: breakGlassIssueAudit, SchemaVersion: 1, RetentionClass: "protected",
			RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, BindingDigest: digest}}})
	if err != nil {
		return identity.CommandResult{}, providerError(ctx, err)
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, b, phase.command, plan)
	if err != nil {
		return result, providerError(ctx, err)
	}
	if reservation == (kernel.Reservation{}) {
		return result, sso.ErrConflict
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return result, providerError(ctx, err)
	}
	result, err = coordinator.ApplyFeature(ctx, work, phase.command)
	if err != nil {
		result, err = coordinator.Abort(work, err)
		return result, providerError(ctx, err)
	}
	result, err = coordinator.Commit(work, result)
	if err == nil && (result.Outcome != identity.CommitOutcomeCommitted || result.AuditEventID == "" || result.Binding != b) {
		err = identity.UnavailableError{}
	}
	return result, providerError(ctx, err)
}

// RecoverBreakGlassIssue reports the original receipt under the configured
// primary query policy. It never returns, recreates or decrypts a credential.
func (s *BreakGlassIssueService) RecoverBreakGlassIssue(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.admin == nil || ctx == nil {
		return identity.CommandResult{}, sso.ErrInvalidInput
	}
	op := kernel.SSOBreakGlassIssueOperation()
	if q.OperationID != op.OperationID || q.ActorKind != authorization.SubjectUser || q.UserID == "" ||
		!providerID(q.RecordID) || q.AnonymousFlowID != "" || q.LinkMode != 0 {
		return identity.CommandResult{}, sso.ErrForbidden
	}
	coordinator, _, err := s.coordinator(&breakGlassIssuePhase{})
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	result, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
	return result, providerError(ctx, err)
}
