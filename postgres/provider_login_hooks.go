package postgres

import (
	"context"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// Login hook kinds name the proposed effect, never the provider's claims.
const (
	LoginHookKindRepeatLogin  = "repeat-login"
	LoginHookKindJITCreate    = "jit-create"
	LoginHookKindLinkExisting = "link-existing"
)

// maximumLoginHookRoles bounds the proposed role identifiers a hook sees;
// a larger proposal fails closed rather than being truncated.
const maximumLoginHookRoles = 32

// LoginHooksConfig selects the shared callback budget and the registered
// non-secret reason codes hooks may return.
type LoginHooksConfig struct {
	Reasons         []identity.PolicyReason
	MaximumDuration time.Duration
}

// LoginHooks is optional immutable SSO login callback policy over the kernel
// identity.HookRunner. Before receives a redacted read-only proposal: the
// kind (repeat-login, jit-create or link-existing), provider, protocol,
// organization, the existing user ID (empty for JIT) and the proposed role
// IDs, sorted and comma-joined, at most 32. It never receives a token, raw
// claim, email or other provider attribute, and enrichment is refused, so a
// hook can deny a proposal but never add identity or privilege. Before runs
// after the protocol exchange and before Work, outside SQL; Work applies only
// the authenticated preparation the hook saw. After observes a fresh known
// outcome after transaction closure and cannot undo it; the outbox stays the
// durable channel. Neither runs on replay or recovery.
type LoginHooks struct{ runner *identity.HookRunner }

// NewLoginHooks fixes the registered read-only proposal fields.
func NewLoginHooks(hooks []identity.Hook, config LoginHooksConfig) (*LoginHooks, error) {
	read := func(name string, sensitivity identity.Sensitivity) identity.HookFieldRegistration {
		return identity.HookFieldRegistration{Name: name, Kind: identity.AttributeString, Sensitivity: sensitivity}
	}
	runner, err := identity.NewHookRunner(hooks, identity.HookRunnerConfig{
		MaximumDuration: config.MaximumDuration,
		Reasons:         config.Reasons,
		Fields: []identity.HookFieldRegistration{
			read("sso_login_kind", identity.SensitivityPublic),
			read("sso_login_protocol", identity.SensitivityPublic),
			read("sso_login_provider", identity.SensitivitySensitive),
			read("sso_login_organization", identity.SensitivitySensitive),
			read("sso_login_user", identity.SensitivitySensitive),
			read("sso_login_roles", identity.SensitivitySensitive),
		},
	})
	if err != nil {
		return nil, err
	}
	return &LoginHooks{runner: runner}, nil
}

// loginHookProposal is the redacted proposal one fresh callback generation
// is about to seal.
type loginHookProposal struct {
	operation    string
	tenant       identity.TenantID
	command      identity.CommandID
	kind         string
	protocol     string
	provider     sso.ProviderID
	organization organization.ID
	user         identity.UserID
	roles        []organization.ID
}

func (p loginHookProposal) context(ctx context.Context) identity.OperationContext {
	out := identity.OperationContext{OperationID: p.operation, TenantID: p.tenant, CommandID: p.command, CorrelationID: string(p.command)}
	if deadline, ok := ctx.Deadline(); ok {
		out.Deadline = deadline
	}
	return out
}

func (p loginHookProposal) fields() ([]identity.HookField, bool) {
	switch p.kind {
	case LoginHookKindRepeatLogin, LoginHookKindLinkExisting:
		if p.user == "" {
			return nil, false
		}
	case LoginHookKindJITCreate:
		if p.user != "" {
			return nil, false
		}
	default:
		return nil, false
	}
	if len(p.roles) > maximumLoginHookRoles || p.provider == "" || p.organization == "" || p.protocol == "" {
		return nil, false
	}
	roles := make([]string, 0, len(p.roles))
	for _, role := range p.roles {
		if role == "" || strings.Contains(string(role), ",") {
			return nil, false
		}
		roles = append(roles, string(role))
	}
	slices.Sort(roles)
	roles = slices.Compact(roles)
	field := func(name, value string, sensitivity identity.Sensitivity) identity.HookField {
		return identity.HookField{Name: name, Value: identity.AttributeScalar{Kind: identity.AttributeString, String: value}, Sensitivity: sensitivity}
	}
	return []identity.HookField{
		field("sso_login_kind", p.kind, identity.SensitivityPublic),
		field("sso_login_protocol", p.protocol, identity.SensitivityPublic),
		field("sso_login_provider", string(p.provider), identity.SensitivitySensitive),
		field("sso_login_organization", string(p.organization), identity.SensitivitySensitive),
		field("sso_login_user", string(p.user), identity.SensitivitySensitive),
		field("sso_login_roles", strings.Join(roles, ","), identity.SensitivitySensitive),
	}, true
}

// before runs the ordered hooks on one fresh proposal. Explicit rejection is
// ForbiddenError; malformed output, errors and timeouts fail closed.
func (h *LoginHooks) before(ctx context.Context, p loginHookProposal) error {
	if h == nil {
		return nil
	}
	fields, ok := p.fields()
	if !ok || h.runner == nil {
		return identity.UnavailableError{}
	}
	result, err := h.runner.Before(ctx, identity.BeforeHookInput{Context: p.context(ctx), Fields: fields})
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

// after observes a fresh known outcome after transaction closure. Its errors
// never change the returned result.
func (h *LoginHooks) after(ctx context.Context, p loginHookProposal, result identity.CommandResult) {
	if h == nil || h.runner == nil {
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
	_ = h.runner.After(ctx, identity.AfterHookInput{Context: p.context(ctx), Observation: identity.HookObservation{Outcome: outcome, Notes: []identity.PolicyReason{}}})
}
