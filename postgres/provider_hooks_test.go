package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type providerHookProbe struct {
	result identity.BeforeHookResult
	err    error
	calls  int
}

func (h *providerHookProbe) Before(context.Context, identity.BeforeHookInput) (identity.BeforeHookResult, error) {
	h.calls++
	return h.result, h.err
}

func (*providerHookProbe) After(context.Context, identity.AfterHookInput) error { return nil }

func TestProviderHooksDecideAndFailClosed(t *testing.T) {
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	proposal := providerHookProposal{operation: "identity.sso.provider.disable", tenant: "tenant", actor: "owner", command: command,
		protocol: "oidc", provider: "provider", organization: "organization"}
	for name, test := range map[string]struct {
		result identity.BeforeHookResult
		err    error
		want   error
	}{
		"continue":  {result: identity.BeforeHookResult{Decision: identity.BeforeHookContinue}},
		"reject":    {result: identity.BeforeHookResult{Decision: identity.BeforeHookReject, Reasons: []identity.PolicyReason{"blocked"}}, want: identity.ForbiddenError{}},
		"error":     {err: errors.New("hook failure"), want: identity.UnavailableError{}},
		"undecided": {result: identity.BeforeHookResult{}, want: identity.UnavailableError{}},
	} {
		t.Run(name, func(t *testing.T) {
			probe := &providerHookProbe{result: test.result, err: test.err}
			hooks, err := NewProviderHooks([]identity.Hook{probe}, ProviderHooksConfig{Reasons: []identity.PolicyReason{"blocked"}, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			got := hooks.before(t.Context(), proposal)
			if (test.want == nil) != (got == nil) || test.want != nil && !errors.Is(got, test.want) && got != test.want {
				t.Fatal("unexpected decision", got)
			}
		})
	}
	probe := &providerHookProbe{result: identity.BeforeHookResult{Decision: identity.BeforeHookContinue}}
	hooks, err := NewProviderHooks([]identity.Hook{probe}, ProviderHooksConfig{Reasons: []identity.PolicyReason{"blocked"}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, malformed := range []func(*providerHookProposal){
		func(p *providerHookProposal) { p.provider = "" },
		func(p *providerHookProposal) { p.organization = "" },
		func(p *providerHookProposal) { p.protocol = "" },
		func(p *providerHookProposal) { p.command = "" },
	} {
		p := proposal
		malformed(&p)
		if err := hooks.before(t.Context(), p); !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("a malformed proposal reached the hooks", err)
		}
	}
	if probe.calls != 0 {
		t.Fatal("a malformed proposal called a hook")
	}
	var absent *ProviderHooks
	if absent.before(t.Context(), proposal) != nil {
		t.Fatal("absent hooks refused a proposal")
	}
}

func TestProviderHooksSelectOnlyRequestKeyOperations(t *testing.T) {
	hooks, err := NewProviderHooks([]identity.Hook{&providerHookProbe{}}, ProviderHooksConfig{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"identity.sso.provider.register-oidc", "identity.sso.provider.register-oauth", "identity.sso.provider.register-saml",
		"identity.sso.provider.enable", "identity.sso.provider.update", "identity.sso.provider.credentials-rotate"} {
		got := hooks.selectCoordinator(kernel.CoordinatorConfig{}, op)
		if got.Hooks == nil || len(got.HookOperations) != 1 || got.HookOperations[0] != op {
			t.Fatal("request-key operation not selected", op)
		}
	}
	for _, op := range []string{"identity.sso.provider.disable", "identity.sso.provider.delete", "identity.sso.signin-start"} {
		if got := hooks.selectCoordinator(kernel.CoordinatorConfig{}, op); got.Hooks != nil || got.HookOperations != nil {
			t.Fatal("canonical or unrelated operation selected the kernel profile", op)
		}
	}
	var absent *ProviderHooks
	if got := absent.selectCoordinator(kernel.CoordinatorConfig{}, "identity.sso.provider.enable"); got.Hooks != nil {
		t.Fatal("absent hooks selected the kernel profile")
	}
}
