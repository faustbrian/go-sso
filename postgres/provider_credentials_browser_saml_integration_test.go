//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

func newProviderCredentialsSAMLBrowserFixture(t *testing.T) (*orgFixture, ssopg.ProviderServiceConfig, ssopg.ProviderCredentialsBrowserConfig, ssopg.ProviderCredentialsBrowserRequest, []byte) {
	t.Helper()
	f, base, config := newProviderFixtureWithUpdates(t, false, sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	installSAMLProviderCredentialHistory(t, f)
	provider, err := base.WithSAMLRegistration("https://sso.example.com", saml.ValidateRegistration)
	if err != nil {
		t.Fatal(err)
	}
	registration := providerSAMLRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	created, err := provider.ProviderRegisterSaml(f.ctx, registration)
	if err != nil || created.Provider.Protocol != "saml" || created.Provider.Enabled || created.Provider.Version != 1 {
		t.Fatal("register genuine disabled static SAML provider", err)
	}
	provider, err = provider.WithSAMLSigningCredentialValidator(saml.ValidateSPSigningCredential)
	if err != nil {
		t.Fatal(err)
	}
	provider, err = provider.ForOrganization(registration.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	_, firstBundle := nativeSAMLLogoutSigningBundle(t)
	defer clear(firstBundle)
	first := nativeSAMLSigningCredentialRequest(t, f, config, created.Provider.ID, 1, 1, firstBundle)
	installed, err := nativeCredentialService(t, provider).ProviderCredentialsRotate(f.ctx, first)
	if err != nil || !installed.Active || installed.Version != 2 || installed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("install real SP signing credential through unchanged native bearer owner", err)
	}
	if retry, err := nativeCredentialService(t, provider).ProviderCredentialsRotate(f.ctx, first); err != nil || !reflect.DeepEqual(retry, installed) {
		t.Fatal("native bearer installation lost its exact original result", err)
	}
	key, err := session.NewCSRFKey(1, []byte("provider-saml-credential-browser-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(f.ctx, f, key, token); err != nil {
		t.Fatal("install original browser cookie and CSRF custody", err)
	}
	browser := ssopg.ProviderCredentialsBrowserConfig{
		TenantID: "org-test-basic", OrganizationID: registration.OrganizationID, Network: "127.0.0.1",
		Cookie: f.auth("org-test-basic", "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key},
		Authority: providerCredentialsBrowserPolicyFunc(providerCredentialsBrowserOwner), IngressKeyID: config.KeyReference, MaximumReferenceLifetime: time.Minute,
	}
	_, secondBundle := nativeSAMLLogoutSigningBundle(t)
	t.Cleanup(func() { clear(secondBundle) })
	native := nativeSAMLSigningCredentialRequest(t, f, config, created.Provider.ID, 2, 2, secondBundle)
	originalKey, err := identity.NewIdempotencyKey([]byte("saml-browser-signing-credential-original"))
	if err != nil {
		t.Fatal(err)
	}
	request := ssopg.ProviderCredentialsBrowserRequest{ProviderID: native.ProviderID, ExpectedVersion: native.ExpectedVersion, CredentialReference: native.CredentialReference, OverlapPolicy: native.OverlapPolicy, Key: originalKey}
	return f, config, browser, request, secondBundle
}

func providerCredentialsSAMLBrowserService(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, browser ssopg.ProviderCredentialsBrowserConfig) *ssopg.ProviderCredentialsSAMLBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderCredentialsSAMLBrowserService(f.pool, config, ssopg.ProviderCredentialsSAMLBrowserConfig{
		Browser: browser, TrustedOrigin: "https://sso.example.com",
		RegistrationValidator: saml.ValidateRegistration, SigningCredentialValidator: saml.ValidateSPSigningCredential,
	})
	if err != nil {
		t.Fatal("select original browser SAML signing-credential rotation", err)
	}
	return service
}

func providerCredentialsSAMLBrowserMetadata(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, request ssopg.ProviderCredentialsBrowserRequest, version uint64) []byte {
	t.Helper()
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(metadata_configuration_envelope,configuration_envelope) FROM sso_providers.providers WHERE provider_id=$1`, request.ProviderID).Scan(&wire); err != nil {
		t.Fatal("read current fixture-owned encrypted SAML configuration", err)
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	binding := request.CredentialReference.Context()
	aad, err := envelope.NewContext(map[string]string{
		"owner": "sso/provider", "tenant": binding.TenantID, "organization": binding.OrganizationID,
		"provider": request.ProviderID, "protocol": "saml", "purpose": "static-configuration", "version": strconv.FormatUint(version, 10),
	})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := config.Envelope.Decrypt(f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		t.Fatal("authenticate original SAML metadata and IdP pins at the exact provider version", err)
	}
	return plain
}

func TestNativeProviderCredentialsSAMLBrowserRotatesAndRecoversExactOriginalKey(t *testing.T) {
	f, config, browser, request, bundle := newProviderCredentialsSAMLBrowserFixture(t)
	originalMetadata := providerCredentialsSAMLBrowserMetadata(t, f, config, request, 2)
	defer clear(originalMetadata)
	before := providerCredentialsBrowserCounts(t, f)
	out, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !out.Active || out.ProviderID != request.ProviderID || out.Version != 3 || out.ReconciliationRequired || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" {
		t.Fatal("original browser did not rotate the disabled SAML provider's real SP signing credential", err)
	}
	after := providerCredentialsBrowserCounts(t, f)
	if after != (providerCredentialsBrowserEffects{before.keys + 1, before.commands + 1, before.effects + 1, before.audits + 1, before.events + 1}) {
		t.Fatal("SAML browser rotation did not retain exactly one native effect set")
	}
	if retry, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, out) || providerCredentialsBrowserCounts(t, f) != after {
		t.Fatal("reconstructed SAML browser lost its exact original result or repeated effects", err)
	}
	var credential, credentialContext []byte
	var protocol, version, generation, credentialVersion string
	var enabled bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.protocol,p.metadata_version::text,p.enabled,c.envelope,c.credential_context,c.generation::text,c.provider_version::text FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.provider_id=$1`, request.ProviderID).Scan(&protocol, &version, &enabled, &credential, &credentialContext, &generation, &credentialVersion); err != nil || protocol != "saml" || version != "3" || enabled || generation != "2" || credentialVersion != "3" {
		t.Fatal("rotation changed SAML activation or IdP pins instead of only the SP signing successor", err)
	}
	currentMetadata := providerCredentialsSAMLBrowserMetadata(t, f, config, request, 3)
	defer clear(currentMetadata)
	if !bytes.Equal(currentMetadata, originalMetadata) {
		t.Fatal("SP signing rotation changed current IdP pins, registered SP origin or non-secret SAML configuration")
	}
	wantCredential, err := request.CredentialReference.EncryptedEnvelope().MarshalBinary()
	if err != nil || !bytes.Equal(credential, wantCredential) {
		t.Fatal("rotation did not retain the exact original encrypted SP signing reference", err)
	}
	wantContext, err := json.Marshal(request.CredentialReference.Context())
	if err != nil || !bytes.Equal(credentialContext, wantContext) || bytes.Contains(credential, bundle) {
		t.Fatal("rotation lost the original signing-credential context or encrypted custody", err)
	}
	projection, err := json.Marshal(out)
	if err != nil {
		t.Fatal("serialize safe SAML credential result", err)
	}
	for _, sensitive := range [][]byte{bundle, credential, []byte(base64.StdEncoding.EncodeToString(bundle)), []byte(base64.StdEncoding.EncodeToString(credential))} {
		if bytes.Contains(projection, sensitive) {
			t.Fatal("SAML credential result disclosed private signing custody")
		}
	}
}

func TestNativeProviderCredentialsSAMLBrowserPreservesCurrentCustodyAndOriginalIntent(t *testing.T) {
	f, config, browser, request, bundle := newProviderCredentialsSAMLBrowserFixture(t)
	out, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !out.Active {
		t.Fatal("rotate original SAML browser signing credential", err)
	}
	after := providerCredentialsBrowserCounts(t, f)
	missingCSRF := browser
	missingCSRF.CSRF = session.CSRFToken{}
	if retry, err := providerCredentialsSAMLBrowserService(t, f, config, missingCSRF).ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("historical SAML signing result bypassed current original browser custody", err)
	}
	withdrawn := browser
	withdrawn.Authority = providerCredentialsBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error) {
		evidence, err := providerCredentialsBrowserOwner(ctx, dc, epoch)
		evidence.Decision.Outcome = authorization.Deny
		return evidence, err
	})
	if retry, err := providerCredentialsSAMLBrowserService(t, f, config, withdrawn).ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("historical SAML signing result bypassed fresh credentials-only authority", err)
	}
	changed := request
	changed.CredentialReference = nativeSAMLSigningCredentialRequest(t, f, config, request.ProviderID, request.ExpectedVersion, 2, bundle).CredentialReference
	if retry, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, changed); !errors.Is(err, sso.ErrConflict) || retry.Active {
		t.Fatal("a replacement encrypted reference reused the original SAML browser key", err)
	}
	missingKey := request
	missingKey.Key = identity.IdempotencyKey{}
	if retry, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, missingKey); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("SAML browser rotation recovered without its original prepared key", err)
	}
	changedIngress := browser
	changedIngress.IngressKeyID = "other-saml-signing-custody"
	if retry, err := providerCredentialsSAMLBrowserService(t, f, config, changedIngress).ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("changed ingress custody recovered the original SAML signing result", err)
	}
	missingOverlap := request
	missingOverlap.OverlapPolicy = sso.CredentialOverlapPolicy{}
	if retry, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, missingOverlap); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(retry, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("SAML browser rotation replaced the original no-overlap policy", err)
	}
	if retry, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, out) || providerCredentialsBrowserCounts(t, f) != after {
		t.Fatal("current original SAML browser custody did not recover its unchanged result and effects", err)
	}
}

func TestNativeProviderCredentialsSAMLBrowserRequiresExactTrustedSelection(t *testing.T) {
	f, config, browser, request, _ := newProviderCredentialsSAMLBrowserFixture(t)
	selection := ssopg.ProviderCredentialsSAMLBrowserConfig{
		Browser: browser, TrustedOrigin: "https://sso.example.com",
		RegistrationValidator: saml.ValidateRegistration, SigningCredentialValidator: saml.ValidateSPSigningCredential,
	}
	before := providerCredentialsBrowserCounts(t, f)
	for _, boundary := range []string{"registration-validator", "signing-validator", "origin"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := selection
			switch boundary {
			case "registration-validator":
				candidate.RegistrationValidator = nil
			case "signing-validator":
				candidate.SigningCredentialValidator = nil
			case "origin":
				candidate.TrustedOrigin = "https://sso.example.com/administrator-path"
			}
			if service, err := ssopg.NewProviderCredentialsSAMLBrowserService(f.pool, config, candidate); !errors.Is(err, sso.ErrInvalidInput) || service != nil {
				t.Fatal("incomplete trusted SAML selection acquired browser signing custody", err)
			}
		})
	}
	otherOrigin := selection
	otherOrigin.TrustedOrigin = "https://other-sp.example.com"
	wrongSP, err := ssopg.NewProviderCredentialsSAMLBrowserService(f.pool, config, otherOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := wrongSP.ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("unregistered SP origin acquired signing rotation authority", err)
	}
	oidc := providerCredentialsBrowserService(t, f, config, browser)
	if out, err := oidc.ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("legacy OIDC browser selection accepted SAML signing ingress", err)
	}
	oauth, err := ssopg.NewProviderCredentialsOAuth2BrowserService(f.pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := oauth.ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("OAuth2 browser selection accepted SAML signing ingress", err)
	}
	otherProtocol := request
	otherProtocol.CredentialReference = nativeCredentialRequest(t, f, config, request.ProviderID, request.ExpectedVersion, 2).CredentialReference
	if out, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, otherProtocol); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("SAML browser selection accepted OIDC client-secret ingress", err)
	}
	if providerCredentialsBrowserCounts(t, f) != before {
		t.Fatal("unselected browser profile or SP origin changed native credential effects")
	}
	if out, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request); err != nil || !out.Active || out.Version != 3 {
		t.Fatal("sibling browser selection displaced the original SAML rotation", err)
	}
}

func TestNativeProviderCredentialsSAMLBrowserDoesNotSelectIDPPinRotation(t *testing.T) {
	f, config, browser, request, _ := newProviderCredentialsSAMLBrowserFixture(t)
	_, certificate := nativeSAMLLogoutTestCertificate(t)
	plain, err := sso.EncodeSAMLIDPSigningCertificates([][]byte{certificate})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	binding := request.CredentialReference.Context()
	binding.Purpose = sso.SAMLIDPSigningCertificatesPurpose
	binding.Generation = binding.ProviderVersion + 1
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := config.Envelope.Encrypt(f.ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: config.KeyReference, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pins := request
	pins.CredentialReference, err = sso.NewEncryptedCredentialReference(f.ctx, config.Envelope, wire, binding)
	if err != nil {
		t.Fatal("authenticate genuine separate IdP pin ingress", err)
	}
	before := providerCredentialsBrowserCounts(t, f)
	if out, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, pins); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("SP signing-only browser selection acquired separate IdP pin rotation", err)
	}
	if providerCredentialsBrowserCounts(t, f) != before {
		t.Fatal("unselected IdP pin purpose changed native credential effects")
	}
	if out, err := providerCredentialsSAMLBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request); err != nil || !out.Active || out.Version != 3 {
		t.Fatal("unselected IdP pin purpose displaced the original SP signing rotation", err)
	}
}
