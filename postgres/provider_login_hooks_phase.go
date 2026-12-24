package postgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// runLoginHooks shows the selected hooks the proposal this fresh generation
// is about to seal. Only an admitted proposal is sealed, and Work applies
// only that authenticated preparation. A rejection is ForbiddenError, which
// callers seal as the generation's terminal refusal.
func (p *providerLoginCallbackPhase) runLoginHooks(ctx context.Context, kind string, user identity.UserID, roles []organization.ID) error {
	if p.loginHooks == nil {
		return nil
	}
	protocol := p.found.Row.Protocol
	if protocol == "" {
		protocol = providerProtocolOIDC
	}
	proposal := loginHookProposal{operation: p.operation().OperationID, tenant: p.found.Row.TenantID, command: p.found.Binding.Metadata.CallbackCommand,
		kind: kind, protocol: protocol, provider: sso.ProviderID(p.found.Row.ProviderID), organization: organization.ID(p.found.Row.OrganizationID), user: user, roles: roles}
	if err := p.loginHooks.before(ctx, proposal); err != nil {
		return err
	}
	p.hookProposal = &proposal
	return nil
}

// signinHookProposal derives the OIDC and OAuth2 sign-in proposal: a JIT
// first login names no user or roles; otherwise the existing user, with the
// OAuth2 role snapshot's or role sync's proposed role IDs.
func signinHookProposal(user identity.UserID, jit *providerLoginJITWire, snapshot *providerLoginOAuth2RoleSnapshotWire, update *providerLoginRoleUpdateWire) (string, identity.UserID, []organization.ID) {
	switch {
	case jit != nil:
		return LoginHookKindJITCreate, "", nil
	case snapshot != nil:
		return LoginHookKindRepeatLogin, user, snapshot.RoleIDs
	case update != nil:
		return LoginHookKindRepeatLogin, user, update.Grants.RoleIDs
	}
	return LoginHookKindRepeatLogin, user, nil
}

// sealLoginHookRefusal seals a hook rejection as this generation's terminal
// refusal, the same browser-visible outcome as any ineligible login; other
// errors stay errors.
func (p *providerLoginCallbackPhase) sealLoginHookRefusal(ctx context.Context, generation uint64, err error) ([]byte, error) {
	if errors.As(err, new(identity.ForbiddenError)) && ctx.Err() == nil {
		return p.sealProviderLoginCallbackRefusal(ctx, generation)
	}
	return nil, err
}

// observeLoginHooks runs After for a fresh generation's known outcome.
func (p *providerLoginCallbackPhase) observeLoginHooks(ctx context.Context, result identity.CommandResult) {
	if p == nil || p.loginHooks == nil || p.hookProposal == nil {
		return
	}
	p.loginHooks.after(ctx, *p.hookProposal, result)
}
