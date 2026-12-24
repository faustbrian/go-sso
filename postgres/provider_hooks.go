package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderHooksConfig selects the shared callback budget and the registered
// non-secret reason codes hooks may return.
type ProviderHooksConfig struct {
	Reasons         []identity.PolicyReason
	MaximumDuration time.Duration
}

// ProviderHooks is optional immutable provider lifecycle policy over the
// kernel identity.HookRunner, selected by ProviderServiceConfig.Hooks.
//
// Register (OIDC, OAuth 2.0 and SAML), enable, update and credentials-rotate
// use the kernel prepared-request profile (CoordinatorConfig.Hooks): Before
// runs once per new request key after request-key authorization and before
// the first durable write, with only operation, tenant, actor and command; a
// rejection is sso.ErrForbidden and writes nothing. After observes the
// ExecutePreparedFeature outcome, replays included with Replayed set.
//
// Disable and delete prepare through canonical request selectors, which the
// kernel profile refuses, so they run the same hooks directly: Before runs
// in the same place (request-key preparation, outside SQL, before the first
// durable write, never on a replayed key) with read-only fields for the
// operation, protocol, provider and organization; After observes a fresh
// committed or not-committed outcome. Neither hook can change the command,
// add enrichment or roll back a commit.
type ProviderHooks struct {
	lifecycle *identity.HookRunner
	direct    *identity.HookRunner
}

// NewProviderHooks fixes both runners over the same ordered hooks.
func NewProviderHooks(hooks []identity.Hook, config ProviderHooksConfig) (*ProviderHooks, error) {
	lifecycle, err := identity.NewHookRunner(hooks, identity.HookRunnerConfig{MaximumDuration: config.MaximumDuration, Reasons: config.Reasons})
	if err != nil {
		return nil, err
	}
	read := func(name string, sensitivity identity.Sensitivity) identity.HookFieldRegistration {
		return identity.HookFieldRegistration{Name: name, Kind: identity.AttributeString, Sensitivity: sensitivity}
	}
	direct, err := identity.NewHookRunner(hooks, identity.HookRunnerConfig{
		MaximumDuration: config.MaximumDuration,
		Reasons:         config.Reasons,
		Fields: []identity.HookFieldRegistration{
			read("sso_provider_operation", identity.SensitivityPublic),
			read("sso_provider_protocol", identity.SensitivityPublic),
			read("sso_provider_id", identity.SensitivitySensitive),
			read("sso_provider_organization", identity.SensitivitySensitive),
		},
	})
	if err != nil {
		return nil, err
	}
	return &ProviderHooks{lifecycle: lifecycle, direct: direct}, nil
}

// providerHookedOperations are the request-key operations the kernel profile
// selects; disable and delete are absent because they run directly.
var providerHookedOperations = map[string]bool{
	"identity.sso.provider.register-oidc":      true,
	"identity.sso.provider.register-oauth":     true,
	"identity.sso.provider.register-saml":      true,
	"identity.sso.provider.enable":             true,
	"identity.sso.provider.update":             true,
	"identity.sso.provider.credentials-rotate": true,
}

// selectCoordinator returns the coordinator configuration that runs the
// kernel hook profile for exactly one selected operation.
func (h *ProviderHooks) selectCoordinator(config kernel.CoordinatorConfig, operation string) kernel.CoordinatorConfig {
	if h == nil || !providerHookedOperations[operation] {
		return config
	}
	config.Hooks, config.HookOperations = h.lifecycle, []string{operation}
	return config
}

// providerHookProposal is the redacted canonical disable or delete request.
type providerHookProposal struct {
	operation    string
	tenant       identity.TenantID
	actor        identity.ActorID
	command      identity.CommandID
	protocol     string
	provider     string
	organization string
}

func (p providerHookProposal) context(ctx context.Context) identity.OperationContext {
	out := identity.OperationContext{OperationID: p.operation, TenantID: p.tenant, ActorID: p.actor, CommandID: p.command, CorrelationID: string(p.command)}
	if deadline, ok := ctx.Deadline(); ok {
		out.Deadline = deadline
	}
	return out
}

func (p providerHookProposal) fields() ([]identity.HookField, bool) {
	if p.operation == "" || p.protocol == "" || p.provider == "" || p.organization == "" || p.command == "" {
		return nil, false
	}
	field := func(name, value string, sensitivity identity.Sensitivity) identity.HookField {
		return identity.HookField{Name: name, Value: identity.AttributeScalar{Kind: identity.AttributeString, String: value}, Sensitivity: sensitivity}
	}
	return []identity.HookField{
		field("sso_provider_operation", p.operation, identity.SensitivityPublic),
		field("sso_provider_protocol", p.protocol, identity.SensitivityPublic),
		field("sso_provider_id", p.provider, identity.SensitivitySensitive),
		field("sso_provider_organization", p.organization, identity.SensitivitySensitive),
	}, true
}

// before runs the ordered hooks on one canonical proposal. Explicit
// rejection is ForbiddenError; malformed output, errors and timeouts fail
// closed.
func (h *ProviderHooks) before(ctx context.Context, p providerHookProposal) error {
	if h == nil {
		return nil
	}
	fields, ok := p.fields()
	if !ok || h.direct == nil {
		return identity.UnavailableError{}
	}
	result, err := h.direct.Before(ctx, identity.BeforeHookInput{Context: p.context(ctx), Fields: fields})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return identity.UnavailableError{}
	}
	switch result.Decision {
	case identity.BeforeHookContinue:
		if len(result.Enrichments) != 0 {
			return identity.UnavailableError{}
		}
		return nil
	case identity.BeforeHookReject:
		return identity.ForbiddenError{}
	default:
		return identity.UnavailableError{}
	}
}

// after observes a fresh known outcome after transaction closure; errors
// never change the returned result.
func (h *ProviderHooks) after(ctx context.Context, p *providerHookProposal, result identity.CommandResult) {
	if h == nil || h.direct == nil || p == nil {
		return
	}
	var outcome identity.AttemptedCommitOutcome
	switch result.Outcome {
	case identity.CommitOutcomeCommitted:
		outcome = identity.AttemptedCommitOutcomeCommitted
	case identity.CommitOutcomeNotCommitted:
		outcome = identity.AttemptedCommitOutcomeNotCommitted
	case identity.CommitOutcomeInvalid, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress:
		// Only a fresh known outcome is observed.
		return
	default:
		return
	}
	_ = h.direct.After(ctx, identity.AfterHookInput{Context: p.context(ctx), Observation: identity.HookObservation{Outcome: outcome, Notes: []identity.PolicyReason{}}})
}

// runCanonicalHooks runs Before for a fresh disable or delete preparation,
// after native admission and before the first durable write. Other
// operations run the kernel profile instead. A rejection is sso.ErrForbidden.
func (p *ProviderContributor) runCanonicalHooks(ctx context.Context, b kernel.RequestKeyPreparationBinding) error {
	hooks := p.service.config.Hooks
	if hooks == nil || (p.disable == nil && p.deletion == nil) {
		return nil
	}
	proposal := providerHookProposal{operation: p.operation().OperationID, tenant: b.Scope.TenantID, actor: b.Scope.ActorID,
		command: b.Admission.CommandID, protocol: p.request.providerProtocol(), provider: p.binding.RecordID, organization: p.request.OrganizationID}
	if err := hooks.before(ctx, proposal); err != nil {
		if errors.As(err, new(identity.ForbiddenError)) {
			return sso.ErrForbidden
		}
		return err
	}
	p.hookProposal = &proposal
	return nil
}
