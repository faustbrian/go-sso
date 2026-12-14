//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func nativeOAuth2CredentialRequest(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, provider string, version, generation uint64) sso.ProviderCredentialsRotateRequest {
	t.Helper()
	request := nativeCredentialRequest(t, f, config, provider, version, generation)
	binding := request.CredentialReference.Context()
	binding.Protocol = "oauth2"
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	sealed, err := config.Envelope.Encrypt(f.ctx, envelope.EncryptRequest{Plaintext: secret, KeyReference: config.KeyReference, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	request.CredentialReference, err = sso.NewEncryptedCredentialReference(f.ctx, config.Envelope, wire, binding)
	if err != nil {
		t.Fatal("authenticate original OAuth2 encrypted credential reference", err)
	}
	return request
}

func newProviderCredentialsOAuth2BrowserFixture(t *testing.T) (*orgFixture, ssopg.ProviderServiceConfig, ssopg.ProviderCredentialsBrowserConfig, ssopg.ProviderCredentialsBrowserRequest, sso.Provider) {
	t.Helper()
	f, base, config := newProviderFixtureWithUpdates(t, false, sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	installOAuthProviderCredentialHistory(t, f)
	providers, err := base.WithOAuthRegistration()
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := base.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://oauth-credentials-sibling.example.com", "oauth-credential-browser-sibling"))
	if err != nil {
		t.Fatal("register ordinary static OIDC sibling", err)
	}
	registration := providerOAuthRegistrationRequest(t, sibling.Provider.OrganizationID)
	created, err := providers.ProviderRegisterOauth(f.ctx, registration)
	if err != nil || created.Provider.Protocol != "oauth2" || created.Provider.Enabled || created.Provider.Version != 1 {
		t.Fatal("register genuine disabled generic OAuth2 provider", err)
	}
	providers, err = providers.ForOrganization(registration.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	installedRequest := nativeOAuth2CredentialRequest(t, f, config, created.Provider.ID, 1, 1)
	installed, err := nativeCredentialService(t, providers).ProviderCredentialsRotate(f.ctx, installedRequest)
	if err != nil || !installed.Active || installed.Version != 2 || installed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("install genuine OAuth2 credential with existing native bearer owner", err)
	}
	if retry, err := nativeCredentialService(t, providers).ProviderCredentialsRotate(f.ctx, installedRequest); err != nil || !reflect.DeepEqual(retry, installed) {
		t.Fatal("native bearer installation lost its exact original result", err)
	}
	key, err := session.NewCSRFKey(1, []byte("provider-oauth2-credential-browser-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(f.ctx, f, key, token); err != nil {
		t.Fatal(err)
	}
	browser := ssopg.ProviderCredentialsBrowserConfig{
		TenantID: "org-test-basic", OrganizationID: registration.OrganizationID, Network: "127.0.0.1",
		Cookie: f.auth("org-test-basic", "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key},
		Authority: providerCredentialsBrowserPolicyFunc(providerCredentialsBrowserOwner), IngressKeyID: config.KeyReference, MaximumReferenceLifetime: time.Minute,
	}
	native := nativeOAuth2CredentialRequest(t, f, config, created.Provider.ID, 2, 2)
	originalKey, err := identity.NewIdempotencyKey([]byte("oauth2-browser-credential-original"))
	if err != nil {
		t.Fatal(err)
	}
	request := ssopg.ProviderCredentialsBrowserRequest{ProviderID: native.ProviderID, ExpectedVersion: native.ExpectedVersion, CredentialReference: native.CredentialReference, OverlapPolicy: native.OverlapPolicy, Key: originalKey}
	return f, config, browser, request, sibling.Provider
}

func providerCredentialsOAuth2BrowserService(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, browser ssopg.ProviderCredentialsBrowserConfig) *ssopg.ProviderCredentialsOAuth2BrowserService {
	t.Helper()
	service, err := ssopg.NewProviderCredentialsOAuth2BrowserService(f.pool, config, browser)
	if err != nil {
		t.Fatal("select original browser generic OAuth2 credential rotation", err)
	}
	return service
}

func TestNativeProviderCredentialsOAuth2BrowserRotatesAndRecoversExactOriginalKey(t *testing.T) {
	f, config, browser, request, sibling := newProviderCredentialsOAuth2BrowserFixture(t)
	var originalConfiguration, siblingConfiguration []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT configuration_envelope FROM sso_providers.providers WHERE provider_id=$1`, request.ProviderID).Scan(&originalConfiguration); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT configuration_envelope FROM sso_providers.providers WHERE provider_id=$1`, sibling.ID).Scan(&siblingConfiguration); err != nil {
		t.Fatal(err)
	}
	before := providerCredentialsBrowserCounts(t, f)
	out, err := providerCredentialsOAuth2BrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !out.Active || out.ProviderID != request.ProviderID || out.Version != 3 || out.ReconciliationRequired || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" {
		t.Fatal("original browser did not rotate the configured disabled OAuth2 provider", err)
	}
	after := providerCredentialsBrowserCounts(t, f)
	if after != (providerCredentialsBrowserEffects{before.keys + 1, before.commands + 1, before.effects + 1, before.audits + 1, before.events + 1}) {
		t.Fatal("OAuth2 browser rotation did not retain exactly one native effect set")
	}
	if retry, err := providerCredentialsOAuth2BrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, out) || providerCredentialsBrowserCounts(t, f) != after {
		t.Fatal("reconstructed OAuth2 browser lost its exact original result or repeated effects", err)
	}
	var configuration, credential []byte
	var protocol, version, generation, credentialVersion string
	var enabled bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.protocol,p.metadata_version::text,p.enabled,p.configuration_envelope,c.envelope,c.generation::text,c.provider_version::text FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.provider_id=$1`, request.ProviderID).Scan(&protocol, &version, &enabled, &configuration, &credential, &generation, &credentialVersion); err != nil || protocol != "oauth2" || version != "3" || enabled || generation != "2" || credentialVersion != "3" || !bytes.Equal(configuration, originalConfiguration) {
		t.Fatal("rotation changed static OAuth2 configuration or activation instead of the exact credential successor", err)
	}
	wantCredential, err := request.CredentialReference.EncryptedEnvelope().MarshalBinary()
	if err != nil || !bytes.Equal(credential, wantCredential) {
		t.Fatal("rotation did not retain the exact original OAuth2 encrypted reference", err)
	}
	var siblingVersion string
	var siblingEnabled bool
	var currentSiblingConfiguration []byte
	var siblingCredentials int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT metadata_version::text,enabled,configuration_envelope,(SELECT count(*) FROM sso_providers.credentials WHERE provider_id=$1) FROM sso_providers.providers WHERE provider_id=$1`, sibling.ID).Scan(&siblingVersion, &siblingEnabled, &currentSiblingConfiguration, &siblingCredentials); err != nil || siblingVersion != "1" || siblingEnabled || !bytes.Equal(currentSiblingConfiguration, siblingConfiguration) || siblingCredentials != 0 {
		t.Fatal("selected OAuth2 credential rotation changed an unselected OIDC sibling", err)
	}
}

func TestNativeProviderCredentialsOAuth2BrowserPreservesOriginalCustodyAndIntent(t *testing.T) {
	f, config, browser, request, _ := newProviderCredentialsOAuth2BrowserFixture(t)
	out, err := providerCredentialsOAuth2BrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !out.Active {
		t.Fatal(err)
	}
	after := providerCredentialsBrowserCounts(t, f)
	missingCSRF := browser
	missingCSRF.CSRF = session.CSRFToken{}
	if retry, err := providerCredentialsOAuth2BrowserService(t, f, config, missingCSRF).ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("historical OAuth2 rotation bypassed current original browser custody", err)
	}
	withdrawn := browser
	withdrawn.Authority = providerCredentialsBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error) {
		evidence, err := providerCredentialsBrowserOwner(ctx, dc, epoch)
		evidence.Decision.Outcome = authorization.Deny
		return evidence, err
	})
	if retry, err := providerCredentialsOAuth2BrowserService(t, f, config, withdrawn).ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("historical OAuth2 rotation bypassed the current credentials operator", err)
	}
	changed := request
	changed.CredentialReference = nativeOAuth2CredentialRequest(t, f, config, request.ProviderID, request.ExpectedVersion, 2).CredentialReference
	if retry, err := providerCredentialsOAuth2BrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, changed); !errors.Is(err, sso.ErrConflict) || retry.Active {
		t.Fatal("changed encrypted OAuth2 reference reused the original browser key", err)
	}
	missingKey := request
	missingKey.Key = identity.IdempotencyKey{}
	if retry, err := providerCredentialsOAuth2BrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, missingKey); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("OAuth2 browser rotation recovered without its original prepared key", err)
	}
	changedProfile := browser
	changedProfile.IngressKeyID = "other-provider-custody"
	if retry, err := providerCredentialsOAuth2BrowserService(t, f, config, changedProfile).ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("changed immutable ingress key recovered the original OAuth2 credential", err)
	}
	if providerCredentialsBrowserCounts(t, f) != after {
		t.Fatal("historical custody or intent checks repeated OAuth2 credential effects")
	}
}

func TestNativeProviderCredentialsOAuth2BrowserPreservesLegacyOIDCRotation(t *testing.T) {
	f, config, browser, oauth, sibling := newProviderCredentialsOAuth2BrowserFixture(t)
	native := nativeCredentialRequest(t, f, config, sibling.ID, 1, 1)
	key, err := identity.NewIdempotencyKey([]byte("oidc-browser-credential-after-oauth-selection"))
	if err != nil {
		t.Fatal(err)
	}
	oidc := ssopg.ProviderCredentialsBrowserRequest{ProviderID: native.ProviderID, ExpectedVersion: native.ExpectedVersion, CredentialReference: native.CredentialReference, OverlapPolicy: native.OverlapPolicy, Key: key}
	legacy := providerCredentialsBrowserService(t, f, config, browser)
	if rejected, err := legacy.ProviderCredentialsRotate(f.ctx, oauth); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(rejected, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("legacy OIDC browser selection accepted OAuth2 credential ingress", err)
	}
	selected := providerCredentialsOAuth2BrowserService(t, f, config, browser)
	if rejected, err := selected.ProviderCredentialsRotate(f.ctx, oidc); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(rejected, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("explicit OAuth2 browser selection accepted OIDC credential ingress", err)
	}
	oidcOut, err := legacy.ProviderCredentialsRotate(f.ctx, oidc)
	if err != nil || !oidcOut.Active || oidcOut.Version != 2 || oidcOut.ProviderID != sibling.ID {
		t.Fatal("additive OAuth2 selection changed original static OIDC credential rotation", err)
	}
	if out, err := selected.ProviderCredentialsRotate(f.ctx, oauth); err != nil || !out.Active || out.Version != 3 || out.ProviderID != oauth.ProviderID {
		t.Fatal("static OIDC rotation displaced the separately selected OAuth2 request", err)
	}
	if retry, err := legacy.ProviderCredentialsRotate(f.ctx, oidc); err != nil || !reflect.DeepEqual(retry, oidcOut) {
		t.Fatal("additive OAuth2 rotation changed the original static OIDC retained result", err)
	}
}

func TestNativeProviderCredentialsOAuth2BrowserLostCommitRecoversExactOriginalResult(t *testing.T) {
	f, config, browser, request, _ := newProviderCredentialsOAuth2BrowserFixture(t)
	before := providerCredentialsBrowserCounts(t, f)
	pool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.credentials")
	service, err := ssopg.NewProviderCredentialsOAuth2BrowserService(pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.ProviderCredentialsRotate(f.ctx, request)
	if !fault.lost.Load() || err == nil || out.Active || !out.ReconciliationRequired || out.Completion.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("lost OAuth2 browser rotation commit disclosed success", err)
	}
	recovered, err := providerCredentialsOAuth2BrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !recovered.Active || recovered.Version != 3 || recovered.Completion.Binding != out.Completion.Binding {
		t.Fatal("original OAuth2 browser key failed exact unknown recovery", err)
	}
	if retry, err := providerCredentialsOAuth2BrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, recovered) {
		t.Fatal("unknown recovery did not retain the exact committed OAuth2 result", err)
	}
	if after := providerCredentialsBrowserCounts(t, f); after != (providerCredentialsBrowserEffects{before.keys + 1, before.commands + 1, before.effects + 1, before.audits + 1, before.events + 1}) {
		t.Fatal("OAuth2 browser unknown recovery repeated actual effects")
	}
}
