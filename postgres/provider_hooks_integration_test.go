//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// providerLifecycleHook records provider lifecycle hook calls and rejects the
// operations named in reject.
type providerLifecycleHook struct {
	reject map[string]bool
	before []identity.BeforeHookInput
	after  []identity.AfterHookInput
}

func (h *providerLifecycleHook) Before(_ context.Context, in identity.BeforeHookInput) (identity.BeforeHookResult, error) {
	h.before = append(h.before, in)
	if h.reject[in.Context.OperationID] {
		return identity.BeforeHookResult{Decision: identity.BeforeHookReject, Reasons: []identity.PolicyReason{"blocked"}}, nil
	}
	return identity.BeforeHookResult{Decision: identity.BeforeHookContinue}, nil
}

func (h *providerLifecycleHook) After(_ context.Context, in identity.AfterHookInput) error {
	h.after = append(h.after, in)
	return nil
}

func (h *providerLifecycleHook) operations(calls []identity.OperationContext) []string {
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.OperationID)
	}
	return out
}

func (h *providerLifecycleHook) beforeOperations() []string {
	calls := make([]identity.OperationContext, 0, len(h.before))
	for _, in := range h.before {
		calls = append(calls, in.Context)
	}
	return h.operations(calls)
}

func (h *providerLifecycleHook) afterOperations() []string {
	calls := make([]identity.OperationContext, 0, len(h.after))
	for _, in := range h.after {
		calls = append(calls, in.Context)
	}
	return h.operations(calls)
}

func providerHookFields(in identity.BeforeHookInput) map[string]string {
	out := map[string]string{}
	for _, f := range in.Fields {
		out[f.Name] = f.Value.String
	}
	return out
}

func newHookedProviderEnableFixture(t *testing.T, hook *providerLifecycleHook) providerEnableFixture {
	t.Helper()
	hooks, err := ssopg.NewProviderHooks([]identity.Hook{hook}, ssopg.ProviderHooksConfig{Reasons: []identity.PolicyReason{"blocked"}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return newProviderEnableFixtureWith(t, "org-test-basic", func(_ *orgFixture, config *ssopg.ProviderServiceConfig) { config.Hooks = hooks })
}

// Register and credentials-rotate run the kernel profile (no fields, After
// committed); a rejected enable writes nothing, the same request then passes;
// a rejected delete writes nothing and a direct delete sees the redacted
// canonical proposal; replays call no hook.
func TestNativeProviderLifecycleHooks(t *testing.T) {
	hook := &providerLifecycleHook{reject: map[string]bool{}}
	x := newHookedProviderEnableFixture(t, hook)
	f := x.f
	if got := hook.beforeOperations(); len(got) != 2 || got[0] != "identity.sso.provider.register-oidc" || got[1] != "identity.sso.provider.credentials-rotate" {
		t.Fatal("register and credentials-rotate did not each run Before once", got)
	}
	for _, in := range hook.before {
		if len(in.Fields) != 0 || in.Context.CommandID == "" || in.Context.TenantID == "" || in.Context.ActorID == "" {
			t.Fatal("the kernel profile passed fields or lost its context", in.Context.OperationID)
		}
	}
	if len(hook.after) != 2 || hook.after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted || hook.after[1].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted {
		t.Fatal("register and credentials-rotate were not observed committed")
	}

	mappings := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeMappings := mappings()
	hook.reject["identity.sso.provider.enable"] = true
	denied, err := x.service.ProviderEnable(f.ctx, x.request)
	if !errors.Is(err, sso.ErrForbidden) || denied.Provider.Enabled {
		t.Fatal("a rejecting hook did not refuse enable", err)
	}
	if mappings() != beforeMappings || len(hook.after) != 2 {
		t.Fatal("a rejected enable wrote a request key or ran After")
	}
	delete(hook.reject, "identity.sso.provider.enable")
	provider := enableRouteFixture(t, x, false)
	if got := hook.beforeOperations(); len(got) != 4 || got[3] != "identity.sso.provider.enable" || hook.afterOperations()[2] != "identity.sso.provider.enable" {
		t.Fatal("the allowed enable did not run Before and After once", got)
	}
	observedEnable := len(hook.after)
	if replay, err := x.service.ProviderEnable(f.ctx, x.request); err != nil || !replay.Provider.Enabled || len(hook.before) != 4 {
		t.Fatal("an enable replay changed outcome or ran Before again", err)
	}
	// A replayed key never runs Before; when the replay reaches
	// ExecutePreparedFeature, the kernel observes it with Replayed set.
	for _, in := range hook.after[observedEnable:] {
		if !in.Observation.Replayed {
			t.Fatal("the enable replay was observed as a fresh outcome")
		}
	}

	installNativeProviderDeletionHistory(t, f, true)
	deletion := nativeProviderDeletionService(t, x.base, false)
	request := sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3}
	calls, observed := len(hook.before), len(hook.after)
	hook.reject["identity.sso.provider.delete"] = true
	if result, err := deletion.ProviderDelete(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || result.Cascade.CascadeID != "" {
		t.Fatal("a rejecting hook did not refuse provider deletion", err)
	}
	var enabled bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT enabled FROM sso_providers.providers WHERE provider_id=$1`, string(provider)).Scan(&enabled); err != nil || !enabled || len(hook.after) != observed {
		t.Fatal("a rejected deletion changed the provider or ran After", err)
	}
	rejected := hook.before[calls]
	fields := providerHookFields(rejected)
	if fields["sso_provider_operation"] != "identity.sso.provider.delete" || fields["sso_provider_protocol"] != "oidc" ||
		fields["sso_provider_id"] != string(provider) || fields["sso_provider_organization"] != string(x.proof.OrganizationID) || len(fields) != 4 {
		t.Fatal("the delete hook did not see exactly the redacted canonical proposal", fields)
	}
	delete(hook.reject, "identity.sso.provider.delete")
	result, err := deletion.ProviderDelete(f.ctx, request)
	if err != nil || result.Cascade.CascadeID == "" {
		t.Fatal("the allowed deletion did not commit", err)
	}
	if len(hook.before) != calls+2 || len(hook.after) != observed+1 || hook.after[observed].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted ||
		hook.after[observed].Context.CommandID != hook.before[calls+1].Context.CommandID {
		t.Fatal("the allowed deletion did not run Before once and observe its commit")
	}
	if _, err := deletion.ProviderDelete(f.ctx, request); err != nil || len(hook.before) != calls+2 || len(hook.after) != observed+1 {
		t.Fatal("a deletion replay ran a hook again", err)
	}
}

// Disable runs the direct runner: a rejection writes nothing, the allowed
// disable sees the redacted proposal and observes its commit, and a replay
// calls no hook.
func TestNativeProviderDisableHooks(t *testing.T) {
	x := newProviderLoginStartFixture(t)
	f := x.enable.f
	hook := &providerLifecycleHook{reject: map[string]bool{"identity.sso.provider.disable": true}}
	hooks, err := ssopg.NewProviderHooks([]identity.Hook{hook}, ssopg.ProviderHooksConfig{Reasons: []identity.PolicyReason{"blocked"}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	config := x.enable.config
	config.Hooks = hooks
	service, err := ssopg.NewProviderService(f.pool, config, f.auth(string(x.enable.proof.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if service, err = service.ForOrganization(string(x.enable.proof.OrganizationID)); err != nil {
		t.Fatal(err)
	}
	if service, err = service.WithProviderDisableAuthorization(providerDisablePolicy{}); err != nil {
		t.Fatal(err)
	}
	request := nativeProviderDisableRequest(t, x, sso.ActiveTransactionDrain)
	before := nativeProviderDisableEffects(t, x)
	if out, err := service.ProviderDisable(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || out.Disabled {
		t.Fatal("a rejecting hook did not refuse disable", err)
	}
	if nativeProviderDisableEffects(t, x) != before || len(hook.after) != 0 {
		t.Fatal("a rejected disable wrote a command, mapping or effect, or ran After")
	}
	assertProviderDisableState(t, x, true, "3")
	fields := providerHookFields(hook.before[0])
	if fields["sso_provider_operation"] != "identity.sso.provider.disable" || fields["sso_provider_protocol"] != "oidc" ||
		fields["sso_provider_id"] != request.ProviderID || fields["sso_provider_organization"] != string(x.enable.proof.OrganizationID) {
		t.Fatal("the disable hook did not see the redacted canonical proposal", fields)
	}
	delete(hook.reject, "identity.sso.provider.disable")
	out, err := service.ProviderDisable(f.ctx, request)
	if err != nil || !out.Disabled || len(hook.before) != 2 || len(hook.after) != 1 ||
		hook.after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted || hook.after[0].Context.CommandID != out.Completion.Binding.CommandID {
		t.Fatal("the allowed disable did not run Before once and observe its commit", err)
	}
	if _, err := service.ProviderDisable(f.ctx, request); err != nil || len(hook.before) != 2 || len(hook.after) != 1 {
		t.Fatal("a disable replay ran a hook again", err)
	}
}
