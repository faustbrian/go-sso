//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func newProviderEnableOAuth2BrowserFixture(t *testing.T) (providerEnableFixture, ssopg.ProviderEnableOAuth2BrowserConfig) {
	t.Helper()
	x := newProviderEnableFixtureForTenant(t, "org-test-basic", sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	installProviderOAuthLifecycleHistory(t, x.f)
	providers, err := x.service.WithOAuthRegistration()
	if err != nil {
		t.Fatal(err)
	}
	providers, err = providers.WithProviderDisableAuthorization(providerDisablePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	registration := providerOAuthRegistrationRequest(t, string(x.proof.OrganizationID))
	registered, err := providers.ProviderRegisterOauth(x.f.ctx, registration)
	if err != nil || registered.Provider.Enabled || registered.Provider.Protocol != "oauth2" {
		t.Fatal("register actual disabled static OAuth2 predecessor", err)
	}
	credential := nativeCredentialRequest(t, x.f, x.config, registered.Provider.ID, 1, 1)
	binding := credential.CredentialReference.Context()
	binding.Protocol = "oauth2"
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{0x39}, 32)
	defer clear(secret)
	sealed, err := x.config.Envelope.Encrypt(x.f.ctx, envelope.EncryptRequest{Plaintext: secret, KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	credential.CredentialReference, err = sso.NewEncryptedCredentialReference(x.f.ctx, x.config.Envelope, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := nativeCredentialService(t, providers).ProviderCredentialsRotate(x.f.ctx, credential)
	if err != nil || installed.Completion.Outcome != identity.CommitOutcomeCommitted || installed.Version != 2 {
		t.Fatal("install actual protocol-bound OAuth2 credential", err)
	}
	x.request.ProviderID = registered.Provider.ID
	x.service = providers
	key, err := session.NewCSRFKey(1, []byte("provider-enable-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(x.f.ctx, x.f, key, token); err != nil {
		t.Fatal(err)
	}
	browser := ssopg.ProviderEnableOAuth2BrowserConfig{
		Browser: ssopg.ProviderEnableBrowserConfig{TenantID: x.proof.TenantID, OrganizationID: string(x.proof.OrganizationID), Network: "127.0.0.1",
			Cookie: x.f.auth(string(x.proof.TenantID), "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key}, Authority: enablePolicy{}},
		DisableAuthority: providerDisablePolicy{},
	}
	return x, browser
}

func providerEnableOAuth2BrowserService(t *testing.T, x providerEnableFixture, b ssopg.ProviderEnableOAuth2BrowserConfig) *ssopg.ProviderEnableBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderEnableOAuth2BrowserService(x.f.pool, x.config, b)
	if err != nil {
		t.Fatal("select explicit static OAuth2 browser readiness", err)
	}
	return service
}

func TestNativeProviderEnableOAuth2BrowserOriginalReadinessAndReplay(t *testing.T) {
	x, browser := newProviderEnableOAuth2BrowserFixture(t)
	request := providerEnableBrowserRequest(x)
	before := providerEnableBrowserEffectCounts(t, x)
	legacy := providerEnableBrowserService(t, x, browser.Browser)
	if rejected, err := legacy.ProviderEnable(x.f.ctx, request); err == nil || !reflect.DeepEqual(rejected, sso.ProviderEnableResult{}) {
		t.Fatal("default OIDC browser owner accepted an OAuth2 predecessor", err)
	}
	service := providerEnableOAuth2BrowserService(t, x, browser)
	out, err := service.ProviderEnable(x.f.ctx, request)
	if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" || out.Completion.Binding.SchemaID != "sso-static-oauth2-enable-v1" || !out.Provider.Enabled || out.Provider.Protocol != "oauth2" || out.Provider.Version != 3 || !reflect.DeepEqual(out.Provider.VerifiedDomains, []string{x.proof.Domain}) {
		t.Fatal("explicit browser profile did not enable the actual ready OAuth2 provider", err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	if after.keys != before.keys+1 || after.commands != before.commands+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("OAuth2 browser enablement did not use one native keyed effect set")
	}
	revokeEnableTestProof(t, x)
	retry, err := providerEnableOAuth2BrowserService(t, x, browser).ProviderEnable(x.f.ctx, request)
	if err != nil || !reflect.DeepEqual(retry, out) {
		t.Fatal("OAuth2 retry replaced original checkpoint or lost exact protocol-bound receipt", err)
	}
	changed := request
	changed.Domain = "another.example.com"
	if rejected, err := service.ProviderEnable(x.f.ctx, changed); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(rejected, sso.ProviderEnableResult{}) {
		t.Fatal("changed OAuth2 readiness intent recovered an original receipt", err)
	}
	if rejected, err := legacy.ProviderEnable(x.f.ctx, request); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(rejected, sso.ProviderEnableResult{}) {
		t.Fatal("OIDC browser owner recovered a retained OAuth2 receipt", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("OAuth2 replay or cross-profile rejection repeated durable effects")
	}
}

func TestNativeProviderEnableOAuth2BrowserRequiresInstalledDisableOwner(t *testing.T) {
	x, browser := newProviderEnableOAuth2BrowserFixture(t)
	for _, boundary := range []string{"missing", "typed-nil"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := browser
			candidate.DisableAuthority = nil
			if boundary == "typed-nil" {
				var owner *providerDisablePolicy
				candidate.DisableAuthority = owner
			}
			if service, err := ssopg.NewProviderEnableOAuth2BrowserService(x.f.pool, x.config, candidate); !errors.Is(err, sso.ErrInvalidInput) || service != nil {
				t.Fatal("OAuth2 browser profile omitted native disable authorization selection", err)
			}
		})
	}
}

func TestNativeProviderEnableOAuth2BrowserRequiresOriginalCSRFAuthority(t *testing.T) {
	x, browser := newProviderEnableOAuth2BrowserFixture(t)
	before := providerEnableBrowserEffectCounts(t, x)
	for _, boundary := range []string{"missing-csrf", "wrong-csrf", "organization", "tenant", "denied", "expired-policy"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := browser
			switch boundary {
			case "missing-csrf":
				candidate.Browser.CSRF = session.CSRFToken{}
			case "wrong-csrf":
				var err error
				candidate.Browser.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			case "organization":
				candidate.Browser.OrganizationID = "other-organization"
			case "tenant":
				candidate.Browser.TenantID = "other-tenant"
			default:
				candidate.Browser.Authority = providerEnableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
					e, err := browser.Browser.Authority.ObserveProviderEnableAuthorization(ctx, dc, epoch)
					if boundary == "denied" {
						e.Decision.Outcome = authorization.Deny
					} else {
						e.ValidUntil = dc.Request.Environment.Time
					}
					return e, err
				})
			}
			if out, err := providerEnableOAuth2BrowserService(t, x, candidate).ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x)); err == nil || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
				t.Fatal("unconfirmed original browser custody enabled OAuth2 provider", err)
			}
		})
	}
	if providerEnableBrowserEffectCounts(t, x) != before {
		t.Fatal("denied OAuth2 browser admission retained lifecycle effects")
	}
}

func TestNativeProviderEnableOAuth2BrowserUnknownAndDisclosureRecovery(t *testing.T) {
	for _, disclosure := range []string{"allowed", "denied"} {
		t.Run(disclosure, func(t *testing.T) {
			x, browser := newProviderEnableOAuth2BrowserFixture(t)
			before := providerEnableBrowserEffectCounts(t, x)
			originalOwner := browser.Browser.Authority
			var observations atomic.Int32
			browser.Browser.Authority = providerEnableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
				evidence, err := originalOwner.ObserveProviderEnableAuthorization(ctx, dc, epoch)
				if observations.Add(1) == 2 && disclosure == "denied" {
					evidence.Decision.Outcome = authorization.Deny
				}
				return evidence, err
			})
			pool, fault := providerLossPool(t, x.f, "UPDATE sso_providers.providers SET enabled=true")
			service, err := ssopg.NewProviderEnableOAuth2BrowserService(pool, x.config, browser)
			if err != nil {
				t.Fatal(err)
			}
			request := providerEnableBrowserRequest(x)
			out, err := service.ProviderEnable(x.f.ctx, request)
			var unknown identity.UnknownCommitError
			if !fault.lost.Load() || observations.Load() != 2 {
				t.Fatal("fixture did not reach actual ambiguous OAuth2 browser completion", err)
			}
			if disclosure == "allowed" {
				if !errors.As(err, &unknown) || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Provider.ID != "" || unknown.CommandID == "" {
					t.Fatal("authorized OAuth2 ambiguity lost original native correlation", err)
				}
			} else if !errors.Is(err, sso.ErrForbidden) || errors.As(err, &unknown) || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
				t.Fatal("withdrawn current authority disclosed ambiguous OAuth2 correlation", err)
			}
			after := providerEnableBrowserEffectCounts(t, x)
			if after.keys != before.keys+1 || after.commands != before.commands+1 || after.audits != before.audits+1 || after.events != before.events+1 {
				t.Fatal("OAuth2 ambiguity did not retain one actual committed effect set")
			}
			browser.Browser.Authority = originalOwner
			revokeEnableTestProof(t, x)
			recovered, err := providerEnableOAuth2BrowserService(t, x, browser).ProviderEnable(x.f.ctx, request)
			if err != nil || recovered.Completion.Outcome != identity.CommitOutcomeCommitted || !recovered.Provider.Enabled || recovered.Provider.Protocol != "oauth2" || recovered.Provider.Version != 3 || (disclosure == "allowed" && recovered.Completion.Binding.CommandID != unknown.CommandID) || providerEnableBrowserEffectCounts(t, x) != after {
				t.Fatal("OAuth2 original-key reconciliation reobserved readiness or repeated effects", err)
			}
		})
	}
}
