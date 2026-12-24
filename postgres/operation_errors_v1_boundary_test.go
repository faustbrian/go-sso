package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

// Every native v1 provider entry point returns its own operation's v1
// variant. Nil or zero owners refuse before any I/O, so no database is needed.
func TestProviderEntryPointsReturnTheirOperationsV1Variant(t *testing.T) {
	ctx := context.Background()
	var service *ProviderService
	var browserRead *ProviderBrowserReadService
	var deletion *ProviderDeletionBrowserService
	var disable *ProviderDisableBrowserService
	var enable *ProviderEnableBrowserService
	var update *ProviderUpdateBrowserService
	var oauthRegistration *ProviderOAuthRegistrationBrowserService
	var oidcRegistration *ProviderRegistrationBrowserService
	var discovered *ProviderRegistrationDiscoveredBrowserService
	var samlRegistration *ProviderSAMLRegistrationBrowserService
	errorOf := func(_ any, err error) error { return err }
	for _, row := range []struct {
		name, operation string
		err             error
	}{
		{"ProviderEnable", "identity.sso.provider.enable", errorOf(service.ProviderEnable(ctx, sso.ProviderEnableRequest{}))},
		{"browser ProviderEnable", "identity.sso.provider.enable", errorOf(enable.ProviderEnable(ctx, ProviderEnableBrowserRequest{}))},
		{"ProviderDisable", "identity.sso.provider.disable", errorOf(service.ProviderDisable(ctx, sso.ProviderDisableRequest{}))},
		{"ProviderDisableOAuth2", "identity.sso.provider.disable", errorOf(service.ProviderDisableOAuth2(ctx, sso.ProviderDisableRequest{}))},
		{"ProviderDisableSAML", "identity.sso.provider.disable", errorOf(service.ProviderDisableSAML(ctx, sso.ProviderDisableRequest{}))},
		{"RetryProviderDisable", "identity.sso.provider.disable", errorOf(service.RetryProviderDisable(ctx, sso.ProviderDisableRequest{}, ""))},
		{"RetryProviderDisableOAuth2", "identity.sso.provider.disable", errorOf(service.RetryProviderDisableOAuth2(ctx, sso.ProviderDisableRequest{}, ""))},
		{"RetryProviderDisableSAML", "identity.sso.provider.disable", errorOf(service.RetryProviderDisableSAML(ctx, sso.ProviderDisableRequest{}, ""))},
		{"browser ProviderDisable", "identity.sso.provider.disable", errorOf(disable.ProviderDisable(ctx, sso.ProviderDisableRequest{}))},
		{"browser ProviderDisableOAuth2", "identity.sso.provider.disable", errorOf(disable.ProviderDisableOAuth2(ctx, sso.ProviderDisableRequest{}))},
		{"browser ProviderDisableSAML", "identity.sso.provider.disable", errorOf(disable.ProviderDisableSAML(ctx, sso.ProviderDisableRequest{}))},
		{"ProviderDelete", "identity.sso.provider.delete", errorOf(service.ProviderDelete(ctx, sso.ProviderDeleteRequest{}))},
		{"RetryProviderDelete", "identity.sso.provider.delete", errorOf(service.RetryProviderDelete(ctx, sso.ProviderDeleteRequest{}, ""))},
		{"browser ProviderDelete", "identity.sso.provider.delete", errorOf(deletion.ProviderDelete(ctx, sso.ProviderDeleteRequest{}))},
		{"browser RetryProviderDelete", "identity.sso.provider.delete", errorOf(deletion.RetryProviderDelete(ctx, sso.ProviderDeleteRequest{}, ""))},
		{"ProviderGet", "identity.sso.provider.get", errorOf(service.ProviderGet(ctx, sso.ProviderGetRequest{}))},
		{"browser ProviderGet", "identity.sso.provider.get", errorOf(browserRead.ProviderGet(ctx, ""))},
		{"ProviderList", "identity.sso.provider.list", errorOf(service.ProviderList(ctx, sso.ProviderListRequest{}))},
		{"browser ProviderList", "identity.sso.provider.list", errorOf(browserRead.ProviderList(ctx, ProviderBrowserReadListRequest{}))},
		{"ProviderUpdate", "identity.sso.provider.update", errorOf(service.ProviderUpdate(ctx, sso.ProviderUpdateRequest{}))},
		{"browser ProviderUpdate", "identity.sso.provider.update", errorOf(update.ProviderUpdate(ctx, ProviderUpdateBrowserRequest{}))},
		{"ProviderRegisterOidc", "identity.sso.provider.register-oidc", errorOf(service.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{}))},
		{"browser ProviderRegisterOidc", "identity.sso.provider.register-oidc", errorOf(oidcRegistration.ProviderRegisterOidc(ctx, ProviderRegistrationBrowserRequest{}))},
		{"discovered ProviderRegisterOidc", "identity.sso.provider.register-oidc", errorOf(discovered.ProviderRegisterOidc(ctx, ProviderRegistrationDiscoveredBrowserRequest{}))},
		{"ProviderRegisterOauth", "identity.sso.provider.register-oauth", errorOf(service.ProviderRegisterOauth(ctx, sso.ProviderRegisterOauthRequest{}))},
		{"ProviderRegisterOauthWithRoleSnapshot", "identity.sso.provider.register-oauth", errorOf(service.ProviderRegisterOauthWithRoleSnapshot(ctx, sso.ProviderRegisterOauthRequest{}))},
		{"browser ProviderRegisterOauth", "identity.sso.provider.register-oauth", errorOf(oauthRegistration.ProviderRegisterOauth(ctx, ProviderOAuthRegistrationBrowserRequest{}))},
		{"ProviderRegisterSaml", "identity.sso.provider.register-saml", errorOf(service.ProviderRegisterSaml(ctx, sso.ProviderRegisterSamlRequest{}))},
		{"browser ProviderRegisterSaml", "identity.sso.provider.register-saml", errorOf(samlRegistration.ProviderRegisterSaml(ctx, ProviderSAMLRegistrationBrowserRequest{}))},
	} {
		if row.err == nil || !strings.HasPrefix(row.err.Error(), row.operation+".") {
			t.Errorf("%s did not return a %s v1 variant: %v", row.name, row.operation, row.err)
		}
	}
}

// The break-glass, enforcement and credential entry points likewise return
// their own operation's v1 variant.
func TestBreakGlassEnforcementAndCredentialEntryPointsReturnTheirV1Variant(t *testing.T) {
	ctx := context.Background()
	var consume *BreakGlassConsumeService
	var canonical *BreakGlassConsumeCanonicalService
	var issue *BreakGlassIssueService
	var keyed *BreakGlassIssueKeyedService
	var update *EnforcementUpdateKeyedService
	var activation *EnforcementActivationService
	var deactivation *EnforcementDeactivationService
	var credentials *ProviderCredentialsService
	var browser *ProviderCredentialsBrowserService
	var oauth2 *ProviderCredentialsOAuth2BrowserService
	var saml *ProviderCredentialsSAMLBrowserService
	errorOf := func(_ any, err error) error { return err }
	for _, row := range []struct {
		name, operation string
		err             error
	}{
		{"BreakGlassConsume", "identity.sso.break-glass.consume", errorOf(consume.BreakGlassConsume(ctx, BreakGlassConsumeRequest{}))},
		{"canonical Consume", "identity.sso.break-glass.consume", errorOf(canonical.Consume(ctx, BreakGlassConsumeObservationRequest{}))},
		{"BreakGlassIssue", "identity.sso.break-glass.issue", errorOf(issue.BreakGlassIssue(ctx, BreakGlassIssueRequest{}))},
		{"keyed Issue", "identity.sso.break-glass.issue", errorOf(keyed.Issue(ctx, BreakGlassIssueKeyedRequest{}))},
		{"EnforcementUpdate", "identity.sso.enforcement.update", errorOf(update.EnforcementUpdate(ctx, EnforcementAdminRequest{}, sso.EnforcementUpdateRequest{}))},
		{"keyed Update", "identity.sso.enforcement.update", errorOf(update.Update(ctx, EnforcementUpdateKeyedRequest{}))},
		{"Activate", "identity.sso.enforcement.update", errorOf(activation.Activate(ctx, EnforcementActivationRequest{}))},
		{"Deactivate", "identity.sso.enforcement.update", errorOf(deactivation.Deactivate(ctx, EnforcementDeactivationRequest{}))},
		{"ProviderCredentialsRotate", "identity.sso.provider.credentials-rotate", errorOf(credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{}))},
		{"ProviderSAMLMetadataRefresh", "identity.sso.provider.credentials-rotate", errorOf(credentials.ProviderSAMLMetadataRefresh(ctx, ProviderSAMLMetadataRefreshRequest{}))},
		{"browser ProviderCredentialsRotate", "identity.sso.provider.credentials-rotate", errorOf(browser.ProviderCredentialsRotate(ctx, ProviderCredentialsBrowserRequest{}))},
		{"OAuth2 browser ProviderCredentialsRotate", "identity.sso.provider.credentials-rotate", errorOf(oauth2.ProviderCredentialsRotate(ctx, ProviderCredentialsBrowserRequest{}))},
		{"SAML browser ProviderCredentialsRotate", "identity.sso.provider.credentials-rotate", errorOf(saml.ProviderCredentialsRotate(ctx, ProviderCredentialsBrowserRequest{}))},
	} {
		if row.err == nil || !strings.HasPrefix(row.err.Error(), row.operation+".") {
			t.Errorf("%s did not return a %s v1 variant: %v", row.name, row.operation, row.err)
		}
	}
}

// The domain, discovery and sign-in start entry points likewise return their
// own operation's v1 variant.
func TestDomainDiscoveryAndSigninEntryPointsReturnTheirV1Variant(t *testing.T) {
	ctx := context.Background()
	var root *sso.Service
	var domain *DomainChallengeBrowserService
	var login *ProviderLoginService
	errorOf := func(_ any, err error) error { return err }
	for _, row := range []struct {
		name, operation string
		err             error
	}{
		{"Service.ChallengeDomain", "identity.sso.domain-challenge", errorOf(root.ChallengeDomain(ctx, sso.DomainChallengeRequest{}))},
		{"Service.VerifyDomain", "identity.sso.domain-verify", errorOf(root.VerifyDomain(ctx, sso.DomainProofRequest{}))},
		{"Service.Discover", "identity.sso.discover", errorOf(root.Discover(ctx, sso.DiscoverRequest{}))},
		{"browser ChallengeDomain", "identity.sso.domain-challenge", errorOf(domain.ChallengeDomain(ctx, DomainChallengeBrowserRequest{}))},
		{"browser VerifyDomain", "identity.sso.domain-verify", errorOf(domain.VerifyDomain(ctx, DomainVerificationBrowserRequest{}))},
		{"SigninStart", "identity.sso.signin-start", errorOf(login.SigninStart(ctx, sso.SigninStartRequest{}, ProviderLoginBrowser{}))},
		{"SigninStartOAuth2", "identity.sso.signin-start", errorOf(login.SigninStartOAuth2(ctx, sso.SigninStartRequest{}, ProviderLoginBrowser{}))},
		{"SigninStartSAML", "identity.sso.signin-start", errorOf(login.SigninStartSAML(ctx, SAMLSigninStartRequest{}, ProviderLoginBrowser{}))},
	} {
		if row.err == nil || !strings.HasPrefix(row.err.Error(), row.operation+".") {
			t.Errorf("%s did not return a %s v1 variant: %v", row.name, row.operation, row.err)
		}
	}
}
