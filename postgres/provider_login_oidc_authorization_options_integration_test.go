//go:build integration

package postgres_test

import (
	"errors"
	"net/url"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
	oidcadapter "github.com/faustbrian/go-sso/oidc"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeOIDCAuthorizationOptionsReachTheSelectedStartAdapter(t *testing.T) {
	x := newProviderLoginStartFixture(t)
	options := oauth.OIDCAuthorizationOptions{Prompt: "consent select_account", LoginHint: "person+hint@example.com"}
	x.config.Profiles[0].AuthorizationOptions = options
	var err error
	x.service, err = ssopg.NewProviderLoginService(newProviderRouter(t, x.enable, 4), x.config)
	if err != nil {
		t.Fatal("construct the native owner with trusted options", err)
	}
	completion := nativeOIDCAdapterStartCompletion(t, x)
	calls := 0
	start, _, err := completion.WithOIDCStartAdapter(func(config ssopg.OIDCStartAdapterConfig) (sso.ProtocolAdapter, error) {
		calls++
		if config.AuthorizationOptions != options {
			t.Fatal("the selected adapter factory lost the original trusted options")
		}
		return oidcadapter.New(oidcadapter.Config{
			Transaction: config.Transaction, CredentialGeneration: config.CredentialGeneration,
			Profile: config.Profile, Mapping: config.Mapping, Authorization: config.Authorization,
			AuthorizationOptions: config.AuthorizationOptions, CapabilityExpiresAt: config.CapabilityExpiresAt, Clock: config.Clock,
		})
	})
	if err != nil {
		t.Fatal("select the released OIDC adapter", err)
	}
	result, err := start.SigninStart(x.enable.f.ctx, x.request, x.browser)
	if err != nil || calls != 1 || result.Completion.Outcome != identity.CommitOutcomeCommitted ||
		result.RedirectURI.Query().Get("prompt") != options.Prompt || result.RedirectURI.Query().Get("login_hint") != options.LoginHint ||
		result.RedirectURI.Query().Get("scope") != "openid email" || result.RedirectURI.Query().Get("response_mode") != "query" {
		t.Fatal("the released adapter did not render the exact committed configured options", err)
	}
	native, err := x.service.SigninStart(x.enable.f.ctx, x.request, x.browser)
	if err != nil || calls != 1 || native.TransactionID != result.TransactionID || !reflect.DeepEqual(native.RedirectURI.Query(), result.RedirectURI.Query()) {
		t.Fatal("adapter selection changed the retained native start request", err)
	}
}

func TestNativeOIDCAuthorizationOptionsReachTheReservedCallbackAdapter(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	options := oauth.OIDCAuthorizationOptions{Prompt: "login", LoginHint: "person+hint@example.com"}
	x.start.config.Profiles[0].AuthorizationOptions = options
	var err error
	x.start.service, err = ssopg.NewProviderLoginService(newProviderRouter(t, x.start.enable, 4), x.start.config)
	if err != nil {
		t.Fatal("construct the native owner with trusted options", err)
	}
	browser, started := newNativeCallbackJourneyAttempt(t, x.start, "options-callback-projection")
	completion, err := ssopg.NewProviderLoginCompletionService(x.start.service, x.completionConfig)
	if err != nil {
		t.Fatal("construct completion for the exact options-bearing original", err)
	}
	profile := x.start.config.Profiles[0]
	protocol, err := completion.SigninProtocolProfile(profile.OrganizationID, profile.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := x.start.enable.f.ctx
	parsed, err := oauth.ParseQueryCallback(ctx, url.Values{"code": {"options-callback-projection"},
		"state": {started.RedirectURI.Query().Get("state")}, "iss": {protocol.Issuer}}.Encode(), protocol)
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Destroy()
	calls := 0
	refused := errors.New("controlled callback projection refusal")
	selected, err := completion.WithOIDCCallbackAdapter(func(config ssopg.OIDCCallbackAdapterConfig) (ssopg.OIDCParsedCallbackAdapter, error) {
		calls++
		if config.AuthorizationOptions != options || config.Transaction.ID != started.TransactionID ||
			config.Authorization.State != started.RedirectURI.Query().Get("state") || config.Authorization.Nonce != started.RedirectURI.Query().Get("nonce") ||
			config.Authorization.PKCEChallenge != started.RedirectURI.Query().Get("code_challenge") {
			t.Fatal("the reserved callback factory lost the exact original configured options")
		}
		return nil, refused
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := selected.SigninParsedCallback(ctx, browser, profile.ProtocolRedirectURI, parsed)
	if err == nil || calls != 1 || x.posts.Load() != 0 || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("callback projection did not remain inside the original reservation or fell back to provider exchange", err)
	}
	assertNativeCallbackRefusalWithholdsIssuance(t, result)
}

func TestNativeOIDCAuthorizationOptionsRecoverOriginalCommittedStartAndRefuseChangedProfile(t *testing.T) {
	x := newProviderLoginStartFixture(t)
	options := oauth.OIDCAuthorizationOptions{Prompt: "login consent", LoginHint: "person+hint@example.com"}
	x.config.Profiles[0].AuthorizationOptions = options
	service, fault := providerLoginLossService(t, x)
	ctx := x.enable.f.ctx
	before := nativeProviderLoginCounts(t, x)
	lost, err := service.SigninStart(ctx, x.request, x.browser)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) ||
		lost.Completion.Outcome != identity.CommitOutcomeUnknown || lost.RedirectURI != (url.URL{}) || lost.TransactionID != "" {
		t.Fatal("a lost commit response disclosed configured hints without acknowledged original custody", err)
	}
	command := lost.Completion.Binding.CommandID
	custody := nativeProviderLoginCustody(t, x, command)
	committed := nativeProviderLoginCounts(t, x)
	if committed.transactions != before.transactions+1 || committed.capabilities != before.capabilities+1 || committed.events != before.events+1 {
		t.Fatal("the lost response did not leave exactly one committed native login")
	}
	restarted, err := ssopg.NewProviderLoginService(newProviderRouter(t, x.enable, 4), x.config)
	if err != nil {
		t.Fatal("restart with the exact selected options", err)
	}
	recovered, err := restarted.SigninStart(ctx, x.request, x.browser)
	if err != nil || recovered.Completion.Outcome != identity.CommitOutcomeCommitted || recovered.Completion.Binding != lost.Completion.Binding ||
		recovered.TransactionID != string(command) || recovered.RedirectURI.Query().Get("prompt") != options.Prompt ||
		recovered.RedirectURI.Query().Get("login_hint") != options.LoginHint || recovered.RedirectURI.Query().Get("scope") != "openid email" {
		t.Fatal("original prepared-key recovery lost its configured hints or native transaction", err)
	}
	replayed, err := restarted.SigninStart(ctx, x.request, x.browser)
	if err != nil || !reflect.DeepEqual(replayed, recovered) || nativeProviderLoginCounts(t, x) != committed ||
		!reflect.DeepEqual(nativeProviderLoginCustody(t, x, command), custody) {
		t.Fatal("replay changed the exact recovered URL or replaced original native custody", err)
	}
	state := recovered.RedirectURI.Query().Get("state")
	if _, _, err := ssopg.ReadProviderLoginCallbackOriginForTest(ctx, restarted, state, x.browser); err != nil {
		t.Fatal("callback could not recover the configured original start", err)
	}
	for name, changedOptions := range map[string]oauth.OIDCAuthorizationOptions{
		"prompt": {Prompt: "consent", LoginHint: options.LoginHint},
		"hint":   {Prompt: options.Prompt, LoginHint: "other@example.com"},
		"zero":   {},
	} {
		t.Run(name, func(t *testing.T) {
			config := x.config
			profile := config.Profiles[0]
			profile.AuthorizationOptions = changedOptions
			config.Profiles = []ssopg.StaticOIDCLoginProfile{profile}
			changed, err := ssopg.NewProviderLoginService(newProviderRouter(t, x.enable, 4), config)
			if err != nil {
				t.Fatal("construct a different valid trusted profile", err)
			}
			if result, err := changed.SigninStart(ctx, x.request, x.browser); err == nil || result.RedirectURI != (url.URL{}) || result.TransactionID != "" {
				t.Fatal("changed static options recovered or replaced an original prepared start")
			}
			if _, _, err := ssopg.ReadProviderLoginCallbackOriginForTest(ctx, changed, state, x.browser); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("callback recovery substituted today's options for the retained original", err)
			}
			after := nativeProviderLoginCounts(t, x)
			if after.transactions != committed.transactions || after.capabilities != committed.capabilities || after.events != committed.events ||
				!reflect.DeepEqual(nativeProviderLoginCustody(t, x, command), custody) {
				t.Fatal("refusing changed options altered committed original custody")
			}
		})
	}
}
