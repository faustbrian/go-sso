package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"maps"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// EnforcementActivationConfig selects the existing primary credential,
// provider, and grant owners. A required-policy runtime must also select
// EnforcementSigninPolicy for its password entry points and must not allow
// other, ungated primary methods to issue ordinary sessions for these tenants.
type EnforcementActivationConfig struct {
	Administration   EnforcementAdminAdmissionConfig
	ProviderRouter   *ProviderRouter
	BreakGlassIssuer *BreakGlassIssueService
	PolicyID         string
	Coordinator      kernel.CoordinatorConfig
}

func (EnforcementActivationConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sso.postgres.EnforcementActivationConfig(redacted)"))
}

func (EnforcementActivationConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (EnforcementActivationConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementActivationRequest names one exact disabled revision and an
// explicit OIDC provider and verified domain. The authenticated owner and
// recovery factor are derived from the original authentication, not selected
// by the caller. Transport owners must independently validate browser origin.
type EnforcementActivationRequest struct {
	Authentication  EnforcementAdminRequest
	CommandID       identity.CommandID
	ExpectedVersion uint64
	Domain          string
	Provider        sso.ProviderID
}

func (EnforcementActivationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.EnforcementActivationRequest(redacted)"))
}
func (EnforcementActivationRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.EnforcementActivationRequest(redacted)")
}
func (EnforcementActivationRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementActivationRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementActivationResult is the original required policy and its durable
// command receipt. It does not include credentials or a recovery grant.
type EnforcementActivationResult struct {
	Policy  sso.EnforcementPolicy
	Receipt identity.CommandResult
}

// EnforcementActivationService owns the initial disabled-to-required native
// profile. It does not expose HTTP, change provider metadata, choose exclusion
// accounts from request data or dispense emergency recovery authority.
type EnforcementActivationService struct {
	pool              *database.Pool
	directory         *kernel.Repository
	admin             *EnforcementAdminAdmissionService
	provider          *ProviderRouter
	issuer            *BreakGlassIssueService
	policyID          string
	coordinatorConfig kernel.CoordinatorConfig
}

func (*EnforcementActivationService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.EnforcementActivationService(redacted)"))
}
func (*EnforcementActivationService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*EnforcementActivationService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewEnforcementActivationService binds the credential, route and recovery
// owners to one configured primary. It creates no schema or background work.
func NewEnforcementActivationService(pool *database.Pool, config EnforcementActivationConfig) (*EnforcementActivationService, error) {
	if pool == nil || pool.Raw() == nil || config.ProviderRouter == nil || config.ProviderRouter.pool != pool ||
		config.BreakGlassIssuer == nil || config.BreakGlassIssuer.pool != pool || config.BreakGlassIssuer.admin == nil ||
		!providerID(config.PolicyID) || config.Administration.PolicyVersion != config.BreakGlassIssuer.config.PolicyVersion {
		return nil, sso.ErrInvalidInput
	}
	admin, err := NewEnforcementAdminAdmissionService(pool, config.Administration)
	if err != nil {
		return nil, err
	}
	coordinator := config.Coordinator
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.QueryPolicy != nil {
		query := *coordinator.QueryPolicy
		coordinator.QueryPolicy = &query
	}
	// This owner needs receipt lookup only. It controls its original sealed
	// authorization and must not inherit a separate prepare/sign-in profile.
	coordinator.AdmissionPolicy, coordinator.FinalAuthentication = nil, nil
	service := &EnforcementActivationService{pool: pool, directory: config.BreakGlassIssuer.directory, admin: admin,
		provider: config.ProviderRouter, issuer: config.BreakGlassIssuer, policyID: config.PolicyID, coordinatorConfig: coordinator}
	if _, _, err := service.coordinator(&enforcementActivationPhase{}); err != nil {
		return nil, sso.ErrInvalidInput
	}
	return service, nil
}

// Activate requires the actual owner to pass both normal update authorization
// and independent grant-issuance authorization. Protected mutation verifies
// the original admin session, current exact provider and verified domain, and
// actual post-change password/TOTP admission. A successful call yields exactly
// one successor revision and associated audit and lifecycle outcome. On an
// ambiguous commit recover the original CommandID, never mint a substitute.
func (s *EnforcementActivationService) Activate(ctx context.Context, request EnforcementActivationRequest) (EnforcementActivationResult, error) {
	out, err := s.activateNative(ctx, request)
	return out, sso.EnforcementUpdateV1Error(err)
}

// activateNative is Activate before its error is mapped onto the v1 variant.
func (s *EnforcementActivationService) activateNative(ctx context.Context, request EnforcementActivationRequest) (EnforcementActivationResult, error) {
	targets, err := nativeEnforcementTargets(request.Domain, request.Provider)
	if err != nil {
		return EnforcementActivationResult{}, err
	}
	return s.activate(ctx, request, targets, string(request.CommandID), enforcementV1Declaration{})
}

// nativeEnforcementTargets is the native profile's single target: an explicit
// provider and its domain in canonical form, as route requests compare it.
func nativeEnforcementTargets(domain string, provider sso.ProviderID) ([]enforcementActivationTarget, error) {
	canonical, err := organization.CanonicalDomain(domain)
	if err != nil || provider == "" {
		return nil, sso.ErrInvalidInput
	}
	return []enforcementActivationTarget{{domain: canonical, provider: provider}}, nil
}

// maximumEnforcementDomains is the v1 VerifiedDomains bound, which is also
// the recorded set's bound.
const maximumEnforcementDomains = 128

// enforcementActivationTarget is one canonical verified domain and, for the
// native profile, the explicit provider it must route to. The v1 profile
// leaves the provider empty: each domain takes its deterministic route.
type enforcementActivationTarget struct {
	domain   string
	provider sso.ProviderID
}

// enforcementActivationRoute is one observed target: its readiness and the
// exact route binding bound into the command intent.
type enforcementActivationRoute struct {
	provider  sso.ProviderID
	readiness enforcementProviderReadiness
	selected  sso.DomainRouteBinding
}

// activate uses only the request's authentication, command and expected
// version; targets name the domains and providers.
func (s *EnforcementActivationService) activate(ctx context.Context, request EnforcementActivationRequest, targets []enforcementActivationTarget, correlation string, declared enforcementV1Declaration) (EnforcementActivationResult, error) {
	var out EnforcementActivationResult
	if ctx == nil || s == nil || s.admin == nil || !validEnforcementActivationPredecessor(request.ExpectedVersion) || !providerID(correlation) ||
		len(targets) == 0 || len(targets) > maximumEnforcementDomains {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(request.CommandID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.admin.maximum)
	defer cancel()
	a, err := s.admin.Observe(ctx, request.Authentication)
	if err != nil {
		return out, err
	}
	recovery, err := s.issuer.observeEnforcementRecovery(ctx, request.Authentication, a)
	if err != nil {
		return out, err
	}
	tenant, org := request.Authentication.TenantID, request.Authentication.OrganizationID
	routes, domains, err := s.provider.observeEnforcementRoutes(ctx, tenant, org, targets)
	if err != nil {
		return out, err
	}
	factor, err := a.state.session.Session.MFAAuthentication().Bindings()
	if err != nil {
		return out, sso.ErrForbidden
	}
	owner, err := newEnforcementRecoveryOwner(a.Actor(), factor)
	if err != nil {
		return out, sso.ErrForbidden
	}
	if err := declared.requireActivation(tenant, org, request.ExpectedVersion+1, owner, domains); err != nil {
		return out, err
	}
	b := identity.CommandBinding{CommandID: request.CommandID, TenantID: tenant, UserID: owner.user,
		ActorID: identity.ActorID(owner.user), ActorKind: authorization.SubjectUser, RecordID: string(org),
		OperationID: enforcementAdminUpdate.OperationID, SchemaID: enforcementAdminUpdate.SchemaID, SchemaVersion: enforcementAdminUpdate.SchemaVersion,
		PolicyID: s.policyID, PolicyVersion: uint64(s.admin.policy), CorrelationID: correlation}
	fields := append(owner.fields(b.RecordID),
		identity.FeatureField{Name: "sso.enforcement.mode", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "required"}})
	fields = append(fields, enforcementRouteFields(routes)...)
	fields, err = declared.bind(fields)
	if err != nil {
		return out, err
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: enforcementAdminUpdate, Fields: fields})
	if err != nil {
		return out, providerError(ctx, err)
	}
	phase := &enforcementActivationPhase{command: command, admin: s.admin, admission: a, csrf: request.Authentication.CSRF,
		routes: routes, recovery: recovery, recoverable: owner, domains: domains,
		lifecycle: kernel.LifecyclePlan{EventType: enforcementActivationEvent, BeforeVersion: request.ExpectedVersion, AfterVersion: request.ExpectedVersion + 1}}
	receipt, err := s.commitActivation(ctx, b, phase)
	out.Receipt = receipt
	if err != nil {
		return out, err
	}
	mode, err := sso.ParseEnforcementMode("required")
	if err != nil {
		return out, sso.ErrUnavailable
	}
	policy, err := sso.NewEnforcementPolicy(sso.EnforcementPolicySpec{TenantID: tenant, OrganizationID: org, Version: phase.lifecycle.AfterVersion, Mode: mode})
	if err != nil {
		return out, sso.ErrUnavailable
	}
	return EnforcementActivationResult{Policy: policy, Receipt: receipt}, nil
}

// enforcementRouteFields binds the routes into the command intent. One route
// keeps its original named fields, so commands journaled before multi-domain
// activation still match. Several routes exceed the intent's field budget, so
// they bind their count and a digest of every route's domain, provider,
// provider version, domain-proof version and credential generation.
func enforcementRouteFields(routes []enforcementActivationRoute) []identity.FeatureField {
	if len(routes) == 1 {
		selected := routes[0].selected
		return []identity.FeatureField{
			{Name: "sso.enforcement.provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(selected.ProviderID)}},
			{Name: "sso.enforcement.domain", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: selected.Proof.Key.Domain}},
			{Name: "sso.enforcement.provider-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: selected.ProviderVersion}},
			{Name: "sso.enforcement.domain-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: selected.Proof.ProofVersion}},
			{Name: "sso.enforcement.credential-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: selected.CredentialGeneration}},
		}
	}
	h := sha256.New()
	for _, route := range routes {
		selected := route.selected
		for _, part := range []string{selected.Proof.Key.Domain, string(selected.ProviderID)} {
			_ = binary.Write(h, binary.BigEndian, uint32(len(part)))
			_, _ = h.Write([]byte(part))
		}
		_ = binary.Write(h, binary.BigEndian, [3]uint64{selected.ProviderVersion, selected.Proof.ProofVersion, selected.CredentialGeneration})
	}
	return []identity.FeatureField{
		{Name: "sso.enforcement.route-count", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(len(routes))}},
		{Name: "sso.enforcement.routes", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: h.Sum(nil)}},
	}
}

func (s *EnforcementActivationService) coordinator(phase *enforcementActivationPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	return newEnforcementMutationCoordinator(s.pool, s.directory, phase, s.coordinatorConfig)
}

func newEnforcementMutationCoordinator(pool *database.Pool, directory *kernel.Repository, phase kernel.FeatureExecutionContributor, config kernel.CoordinatorConfig) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, lifecycle, phase})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, config)
	return coordinator, registry, err
}

func (s *EnforcementActivationService) commitActivation(ctx context.Context, b identity.CommandBinding, phase *enforcementActivationPhase) (identity.CommandResult, error) {
	coordinator, registry, err := s.coordinator(phase)
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	return commitEnforcementMutation(ctx, coordinator, registry, b, phase.command,
		kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: enforcementAdminUpdate}, phase.lifecycle, phase.admission.state.evaluated)
}

func commitEnforcementMutation(ctx context.Context, coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry,
	b identity.CommandBinding, command identity.Command, feature kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, occurred time.Time,
) (identity.CommandResult, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	const subject = "organization"
	const retention = "protected"
	seed, err := builder.Build(audit.RecordInput{OccurredAt: occurred, Action: feature.Operation.OperationID,
		Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: subject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10),
			"aggregate.after_version":  strconv.FormatUint(lifecycle.AfterVersion, 10), "retention.class": retention}})
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, feature.Operation, subject, seed)
	if err != nil {
		return identity.CommandResult{}, providerError(ctx, err)
	}
	plan, err := coordinator.PrepareCommandPlan(b, command, kernel.CommandPlan{Contributors: registry.Descriptors(),
		SubjectType: subject, Feature: &feature, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: feature.Operation.OperationID, SchemaVersion: 1, RetentionClass: retention,
			RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, BindingDigest: digest}}})
	if err != nil {
		return identity.CommandResult{}, providerError(ctx, err)
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err != nil {
		return result, providerError(ctx, err)
	}
	if reservation == (kernel.Reservation{}) {
		// The exact command and intent are already journaled.
		return result, errEnforcementJournaled{}
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return result, providerError(ctx, err)
	}
	result, err = coordinator.ApplyFeature(ctx, work, command)
	if err != nil {
		result, err = coordinator.Abort(work, err)
		return result, providerError(ctx, err)
	}
	result, err = coordinator.Commit(work, result)
	if result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	if err == nil && (result.Outcome != identity.CommitOutcomeCommitted || result.Binding != b || result.AuditEventID == "" || result.Feature == nil ||
		result.Feature.Operation != feature.Operation || result.Feature.BeforeVersion != lifecycle.BeforeVersion || result.Feature.AfterVersion != lifecycle.AfterVersion) {
		err = identity.UnavailableError{}
	}
	return result, providerError(ctx, err)
}

// Recover reports the original receipt under the configured primary query
// policy. It never applies another transition or creates recovery credentials.
func (s *EnforcementActivationService) Recover(ctx context.Context, query identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.admin == nil || ctx == nil {
		return identity.CommandResult{}, sso.ErrInvalidInput
	}
	if query.OperationID != enforcementAdminUpdate.OperationID || query.ActorKind != authorization.SubjectUser || query.ActorID != identity.ActorID(query.UserID) ||
		!providerID(string(query.UserID)) || !providerID(query.RecordID) || query.AnonymousFlowID != "" || query.LinkMode != 0 {
		return identity.CommandResult{}, sso.ErrForbidden
	}
	coordinator, _, err := s.coordinator(&enforcementActivationPhase{})
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	result, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
	return result, providerError(ctx, err)
}
