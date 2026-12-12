//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

func newProviderEnableSAMLBrowserFixture(t *testing.T) (providerEnableFixture, ssopg.ProviderEnableSAMLBrowserConfig) {
	t.Helper()
	_, bundle := nativeSAMLLogoutSigningBundle(t)
	defer clear(bundle)
	return newProviderEnableSAMLBrowserFixtureWithBundle(t, bundle)
}

func newProviderEnableSAMLBrowserFixtureWithBundle(t *testing.T, bundle []byte) (providerEnableFixture, ssopg.ProviderEnableSAMLBrowserConfig) {
	t.Helper()
	x := newProviderSAMLActivationFixtureWithBundle(t, "org-test-basic", bundle)
	installSAMLIDPStorage(t, x.f, sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	key, err := session.NewCSRFKey(1, []byte("provider-enable-saml-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(x.f.ctx, x.f, key, token); err != nil {
		t.Fatal("select original SAML enablement cookie and CSRF custody", err)
	}
	browser := ssopg.ProviderEnableSAMLBrowserConfig{
		Browser: ssopg.ProviderEnableBrowserConfig{
			TenantID: x.proof.TenantID, OrganizationID: string(x.proof.OrganizationID), Network: "127.0.0.1",
			Cookie: x.f.auth(string(x.proof.TenantID), "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key}, Authority: enablePolicy{},
		},
		DisableAuthority: providerDisablePolicy{}, TrustedOrigin: "https://sso.example.com",
		RegistrationValidator: saml.ValidateRegistration, SigningCredentialValidator: saml.ValidateSPSigningCredential,
	}
	return x, browser
}

func providerEnableSAMLBrowserService(t *testing.T, x providerEnableFixture, b ssopg.ProviderEnableSAMLBrowserConfig) *ssopg.ProviderEnableBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderEnableSAMLBrowserService(x.f.pool, x.config, b)
	if err != nil {
		t.Fatal("select native SAML browser enablement", err)
	}
	return service
}

func TestNativeProviderEnableSAMLBrowserCommitsExactSuccessorAndRecoversOriginal(t *testing.T) {
	x, browser := newProviderEnableSAMLBrowserFixture(t)
	request := providerEnableBrowserRequest(x)
	before := providerEnableBrowserEffectCounts(t, x)
	oidc := providerEnableBrowserService(t, x, browser.Browser)
	oauth, err := ssopg.NewProviderEnableOAuth2BrowserService(x.f.pool, x.config, ssopg.ProviderEnableOAuth2BrowserConfig{Browser: browser.Browser, DisableAuthority: browser.DisableAuthority})
	if err != nil {
		t.Fatal(err)
	}
	for _, sibling := range []*ssopg.ProviderEnableBrowserService{oidc, oauth} {
		if out, err := sibling.ProviderEnable(x.f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
			t.Fatal("sibling browser protocol enabled the disabled SAML predecessor", err)
		}
	}
	out, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request)
	if err != nil || !out.Provider.Enabled || out.Provider.ID != request.ProviderID || out.Provider.Protocol != "saml" || out.Provider.Version != 3 || out.Provider.MappingVersion != 3 ||
		!reflect.DeepEqual(out.Provider.VerifiedDomains, []string{x.proof.Domain}) || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" {
		t.Fatal("original browser did not enable the exact SAML predecessor with actual signing custody", err)
	}
	var enabled bool
	var version, protocol string
	if err = x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT enabled,metadata_version::text,protocol FROM sso_providers.providers WHERE provider_id=$1`, request.ProviderID).Scan(&enabled, &version, &protocol); err != nil || !enabled || version != "3" || protocol != "saml" {
		t.Fatal("SAML browser successor did not persist at the selected native owner", err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	if after.keys != before.keys+1 || after.commands != before.commands+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("SAML browser enablement did not commit exactly one native effect set")
	}
	revokeEnableTestProof(t, x)
	if retry, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request); err != nil || !reflect.DeepEqual(retry, out) {
		t.Fatal("SAML browser restart replaced original readiness or command custody", err)
	}
	for _, sibling := range []*ssopg.ProviderEnableBrowserService{oidc, oauth} {
		if denied, err := sibling.ProviderEnable(x.f.ctx, request); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(denied, sso.ProviderEnableResult{}) {
			t.Fatal("sibling browser profile disclosed the retained SAML result", err)
		}
	}
	changed := browser
	changed.TrustedOrigin = "https://other-sp.example.com"
	if denied, err := providerEnableSAMLBrowserService(t, x, changed).ProviderEnable(x.f.ctx, request); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(denied, sso.ProviderEnableResult{}) {
		t.Fatal("changed trusted SP origin recovered original browser intent", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("SAML recovery or sibling denial repeated enablement effects")
	}
}

func TestNativeProviderEnableSAMLBrowserRequiresCurrentOriginalCustodyOnRecovery(t *testing.T) {
	x, browser := newProviderEnableSAMLBrowserFixture(t)
	request := providerEnableBrowserRequest(x)
	out, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	denied := browser
	denied.Browser.Authority = enablePolicy{deny: true}
	if result, err := providerEnableSAMLBrowserService(t, x, denied).ProviderEnable(x.f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, sso.ProviderEnableResult{}) {
		t.Fatal("withdrawn current org:sso-write authority disclosed retained SAML result", err)
	}
	currentToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(x.f.ctx, x.f, browser.Browser.CSRFKeys[0], currentToken); err != nil {
		t.Fatal(err)
	}
	if result, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, sso.ProviderEnableResult{}) {
		t.Fatal("withdrawn original CSRF disclosed retained SAML result", err)
	}
	browser.Browser.CSRF = currentToken
	if recovered, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request); err != nil || !reflect.DeepEqual(recovered, out) {
		t.Fatal("current original browser custody failed to recover exact SAML history", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("SAML recovery authorization changed durable effects")
	}
}

func TestNativeProviderEnableSAMLBrowserRecoversOriginalUnknownOutcome(t *testing.T) {
	x, browser := newProviderEnableSAMLBrowserFixture(t)
	pool, fault := providerLossPool(t, x.f, "UPDATE sso_providers.providers SET enabled=true")
	service, err := ssopg.NewProviderEnableSAMLBrowserService(pool, x.config, browser)
	if err != nil {
		t.Fatal(err)
	}
	request := providerEnableBrowserRequest(x)
	out, err := service.ProviderEnable(x.f.ctx, request)
	var unknown identity.UnknownCommitError
	if !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Provider.ID != "" {
		t.Fatal("fixture did not retain the original unknown SAML enablement", err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	revokeEnableTestProof(t, x)
	recovered, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request)
	if err != nil || !recovered.Provider.Enabled || recovered.Provider.Protocol != "saml" || recovered.Completion.Binding.CommandID != unknown.CommandID || recovered.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("SAML browser retry replaced original unknown command or readiness", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("unknown SAML recovery repeated native effects")
	}
}

func TestNativeProviderEnableSAMLBrowserRequiresCompleteTrustedSelection(t *testing.T) {
	x, browser := newProviderEnableSAMLBrowserFixture(t)
	for _, boundary := range []string{"disable", "typed-nil-disable", "registration-validator", "signer-validator", "origin"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := browser
			switch boundary {
			case "disable":
				candidate.DisableAuthority = nil
			case "typed-nil-disable":
				var owner *providerDisablePolicy
				candidate.DisableAuthority = owner
			case "registration-validator":
				candidate.RegistrationValidator = nil
			case "signer-validator":
				candidate.SigningCredentialValidator = nil
			case "origin":
				candidate.TrustedOrigin = "https://sso.example.com/administrator-path"
			}
			if service, err := ssopg.NewProviderEnableSAMLBrowserService(x.f.pool, x.config, candidate); !errors.Is(err, sso.ErrInvalidInput) || service != nil {
				t.Fatal("incomplete trusted SAML selection acquired browser enablement", err)
			}
		})
	}
}

func TestNativeProviderEnableSAMLBrowserFinalDisclosureDenialWithholdsOriginalReceipt(t *testing.T) {
	x, browser := newProviderEnableSAMLBrowserFixture(t)
	original := browser.Browser.Authority
	var observations atomic.Int32
	browser.Browser.Authority = providerEnableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
		evidence, err := original.ObserveProviderEnableAuthorization(ctx, dc, epoch)
		if observations.Add(1) == 2 {
			evidence.Decision.Outcome = authorization.Deny
		}
		return evidence, err
	})
	request := providerEnableBrowserRequest(x)
	if out, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) || observations.Load() != 2 {
		t.Fatal("final current SAML authority denial disclosed committed receipt", err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	browser.Browser.Authority = original
	if out, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request); err != nil || !out.Provider.Enabled || out.Provider.Protocol != "saml" || out.Completion.Binding.CommandID == "" {
		t.Fatal("restored current authority did not recover original committed SAML receipt", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("SAML disclosure recovery repeated effects")
	}
}

func TestNativeProviderEnableSAMLBrowserRejectsRevokedProofBeforePreparation(t *testing.T) {
	x, browser := newProviderEnableSAMLBrowserFixture(t)
	revokeEnableTestProof(t, x)
	before := providerEnableBrowserEffectCounts(t, x)
	if out, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x)); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
		t.Fatal("revoked primary proof enabled a disabled SAML provider", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != before {
		t.Fatal("revoked SAML readiness retained native enablement effects")
	}
}

func TestNativeProviderEnableSAMLBrowserRejectsMalformedInstalledSigner(t *testing.T) {
	x, browser := newProviderEnableSAMLBrowserFixtureWithBundle(t, []byte("not-an-SP-signing-bundle"))
	before := providerEnableBrowserEffectCounts(t, x)
	if out, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x)); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
		t.Fatal("browser enablement accepted encrypted custody without a valid matching SP signer and certificate", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != before {
		t.Fatal("malformed SAML signer retained native enablement effects")
	}
}

func TestNativeProviderEnableSAMLBrowserDoesNotActivateFromRegistrationAlone(t *testing.T) {
	x, browser := newProviderEnableSAMLBrowserFixture(t)
	registrationBrowser := ssopg.ProviderRegistrationBrowserConfig{
		TenantID: browser.Browser.TenantID, OrganizationID: browser.Browser.OrganizationID, Network: browser.Browser.Network,
		Cookie: browser.Browser.Cookie, CSRF: browser.Browser.CSRF, CSRFKeys: browser.Browser.CSRFKeys,
		Authority: providerRegistrationBrowserPolicyFunc(providerRegistrationBrowserOwner),
	}
	registration, err := ssopg.NewProviderSAMLRegistrationBrowserService(x.f.pool, x.config, registrationBrowser, browser.TrustedOrigin, saml.ValidateRegistration)
	if err != nil {
		t.Fatal(err)
	}
	native := providerSAMLRegistrationRequest(t, browser.Browser.OrganizationID)
	native.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("browser-registration-only-saml"))
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := native.Configuration.Spec()
	spec.EntityID = "urn:example:registration-only-idp"
	configuration, err := sso.NewSAMLConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := registration.ProviderRegisterSaml(x.f.ctx, ssopg.ProviderSAMLRegistrationBrowserRequest{Configuration: configuration, Domains: native.Domains, Mapping: native.Mapping, Key: native.IdempotencyKey})
	if err != nil || registered.Provider.Enabled || registered.Provider.Version != 1 || registered.Provider.Protocol != "saml" {
		t.Fatal("browser registration did not leave the exact SAML provider disabled", err)
	}
	request := providerEnableBrowserRequest(x)
	request.ProviderID, request.ExpectedVersion = registered.Provider.ID, 1
	before := providerEnableBrowserEffectCounts(t, x)
	if out, err := providerEnableSAMLBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
		t.Fatal("SAML browser registration without installed signer acquired enablement", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != before {
		t.Fatal("registration-only SAML readiness retained enablement effects")
	}
}
