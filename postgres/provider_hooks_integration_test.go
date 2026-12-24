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

func providerLifecycleHooks(t *testing.T, hook *providerLifecycleHook) *ssopg.ProviderHooks {
	t.Helper()
	hooks, err := ssopg.NewProviderHooks([]identity.Hook{hook}, ssopg.ProviderHooksConfig{Reasons: []identity.PolicyReason{"blocked"}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return hooks
}

func hookedProviderService(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, hook *providerLifecycleHook) *ssopg.ProviderService {
	t.Helper()
	config.Hooks = providerLifecycleHooks(t, hook)
	service, err := ssopg.NewProviderService(f.pool, config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose hooks-enabled provider administration", err)
	}
	return withProviderUpdateOwner(t, service)
}

// assertProviderHookCommitted requires exactly one Before and one committed
// After for operation, on the same command.
func assertProviderHookCommitted(t *testing.T, hook *providerLifecycleHook, operation string, command identity.CommandID) {
	t.Helper()
	if len(hook.before) != 1 || len(hook.after) != 1 || hook.before[0].Context.OperationID != operation || hook.after[0].Context.OperationID != operation ||
		hook.before[0].Context.CommandID != command || hook.after[0].Context.CommandID != command || len(hook.before[0].Fields) != 0 ||
		hook.after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted {
		t.Fatal("the hooks-enabled operation did not run Before once and observe its commit", operation, hook.beforeOperations(), hook.afterOperations())
	}
}

// Every request-key provider operation constructs and commits with hooks
// selected: update, register-oauth, register-saml and the browser enable and
// registration variants each run one Before and observe one commit.
func TestNativeProviderLifecycleHooksCoverEveryRequestKeyVariant(t *testing.T) {
	t.Run("update", func(t *testing.T) {
		f, service, config := newProviderFixture(t)
		registration := providerRequest(t, "https://hooked-update.example.com", "hooked-update-registration")
		created, err := service.ProviderRegisterOidc(f.ctx, registration)
		if err != nil {
			t.Fatal(err)
		}
		hook := &providerLifecycleHook{}
		bound, err := hookedProviderService(t, f, config, hook).ForOrganization(registration.OrganizationID)
		if err != nil {
			t.Fatal(err)
		}
		out, err := bound.ProviderUpdate(f.ctx, providerUpdateRequest(t, registration, created.Provider.ID, 1, "hooked-update"))
		if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("hooks-enabled update did not commit", err)
		}
		assertProviderHookCommitted(t, hook, "identity.sso.provider.update", out.Completion.Binding.CommandID)
	})
	t.Run("register-oauth", func(t *testing.T) {
		f, _, config := newProviderFixture(t)
		installProviderProtocolHistory(t, f)
		hook := &providerLifecycleHook{}
		service, err := hookedProviderService(t, f, config, hook).WithOAuthRegistration()
		if err != nil {
			t.Fatal(err)
		}
		out, err := service.ProviderRegisterOauth(f.ctx, providerOAuthRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV"))
		if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("hooks-enabled OAuth registration did not commit", err)
		}
		assertProviderHookCommitted(t, hook, "identity.sso.provider.register-oauth", out.Completion.Binding.CommandID)
	})
	t.Run("register-saml", func(t *testing.T) {
		f, _, config := newProviderFixture(t)
		installProviderProtocolHistory(t, f)
		installSAMLProviderRegistrationHistory(t, f)
		hook := &providerLifecycleHook{}
		service, err := hookedProviderService(t, f, config, hook).WithSAMLRegistration("https://sso.example.com", validateSAMLRegistrationFixture)
		if err != nil {
			t.Fatal(err)
		}
		out, err := service.ProviderRegisterSaml(f.ctx, providerSAMLRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV"))
		if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("hooks-enabled SAML registration did not commit", err)
		}
		assertProviderHookCommitted(t, hook, "identity.sso.provider.register-saml", out.Completion.Binding.CommandID)
	})
	t.Run("browser-enable", func(t *testing.T) {
		x, browser := newProviderEnableBrowserFixture(t)
		hook := &providerLifecycleHook{}
		config := x.config
		config.Hooks = providerLifecycleHooks(t, hook)
		service, err := ssopg.NewProviderEnableBrowserService(x.f.pool, config, browser)
		if err != nil {
			t.Fatal(err)
		}
		out, err := service.ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x))
		if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("hooks-enabled browser enable did not commit", err)
		}
		assertProviderHookCommitted(t, hook, "identity.sso.provider.enable", out.Completion.Binding.CommandID)
	})
	t.Run("browser-registration", func(t *testing.T) {
		f, config, browser, request := newProviderRegistrationBrowserFixture(t)
		hook := &providerLifecycleHook{}
		config.Hooks = providerLifecycleHooks(t, hook)
		service, err := ssopg.NewProviderRegistrationBrowserService(f.pool, config, browser)
		if err != nil {
			t.Fatal(err)
		}
		out, err := service.ProviderRegisterOidc(f.ctx, request)
		if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("hooks-enabled browser registration did not commit", err)
		}
		assertProviderHookCommitted(t, hook, "identity.sso.provider.register-oidc", out.Completion.Binding.CommandID)
	})
}

// The integrator cannot select kernel hooks on the shared coordinator
// configuration; only ProviderServiceConfig.Hooks selects them, per operation.
func TestNativeProviderServiceRejectsIntegratorCoordinatorHooks(t *testing.T) {
	f, _, config := newProviderFixture(t)
	runner, err := identity.NewHookRunner([]identity.Hook{&providerLifecycleHook{}}, identity.HookRunnerConfig{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ssopg.ProviderServiceConfig){
		"runner": func(c *ssopg.ProviderServiceConfig) { c.Coordinator.Hooks = runner },
		"operations": func(c *ssopg.ProviderServiceConfig) {
			c.Coordinator.HookOperations = []string{"identity.sso.provider.enable"}
		},
	} {
		selected := config
		change(&selected)
		if _, err := ssopg.NewProviderService(f.pool, selected, f.auth("org-test-basic", "owner"), "127.0.0.1"); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("integrator-selected coordinator hooks were accepted", name, err)
		}
	}
}
