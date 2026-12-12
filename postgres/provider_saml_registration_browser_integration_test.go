//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

const samlBrowserOrigin = "https://sso.example.com"

func newSAMLRegistrationBrowserFixture(t *testing.T) (*orgFixture, ssopg.ProviderServiceConfig, ssopg.ProviderRegistrationBrowserConfig, ssopg.ProviderSAMLRegistrationBrowserRequest, ssopg.ProviderRegistrationBrowserRequest) {
	t.Helper()
	f, config, browser, oidc := newProviderRegistrationBrowserFixture(t)
	installProviderUpdates(t, f)
	installProviderProtocolHistory(t, f)
	installSAMLProviderRegistrationHistory(t, f)
	native := providerSAMLRegistrationRequest(t, browser.OrganizationID)
	request := ssopg.ProviderSAMLRegistrationBrowserRequest{Configuration: native.Configuration, Domains: native.Domains, Mapping: native.Mapping, Key: native.IdempotencyKey}
	return f, config, browser, request, oidc
}

func samlRegistrationBrowserService(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, browser ssopg.ProviderRegistrationBrowserConfig) *ssopg.ProviderSAMLRegistrationBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderSAMLRegistrationBrowserService(f.pool, config, browser, samlBrowserOrigin, saml.ValidateRegistration)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestNativeProviderSAMLRegistrationBrowserCommitsOriginalAndRecoversExactDisabledConfiguration(t *testing.T) {
	f, config, browser, request, _ := newSAMLRegistrationBrowserFixture(t)
	out, err := samlRegistrationBrowserService(t, f, config, browser).ProviderRegisterSaml(f.ctx, request)
	if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.OperationID != "identity.sso.provider.register-saml" || out.Completion.Binding.CommandID == "" || out.Provider.ID == "" || out.Provider.Protocol != "saml" || out.Provider.Enabled || out.Provider.Version != 1 || out.Provider.MappingVersion != 3 || len(out.Provider.VerifiedDomains) != 0 || out.VerificationRequirementCount != 1 {
		t.Fatal("genuine browser SAML registration did not commit safe original disabled v1", err)
	}
	assertSAMLRegistrationEffects(t, f, 1, 1, 1, 1)
	var original []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT configuration_envelope FROM sso_providers.providers WHERE provider_id=$1`, out.Provider.ID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	if replay, err := samlRegistrationBrowserService(t, f, config, browser).ProviderRegisterSaml(f.ctx, request); err != nil || !reflect.DeepEqual(replay, out) {
		t.Fatal("reconstructed browser lost original disabled SAML receipt", err)
	}
	for _, boundary := range []string{"IdP configuration", "domains", "mapping", "deployment origin"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := request
			service := samlRegistrationBrowserService(t, f, config, browser)
			switch boundary {
			case "IdP configuration":
				spec, _ := request.Configuration.Spec()
				spec.RedirectEndpoint = "https://idp.example.com/changed"
				candidate.Configuration, err = sso.NewSAMLConfiguration(spec)
			case "domains":
				candidate.Domains = []string{"other.example.com"}
			case "mapping":
				candidate.Mapping, err = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "name_id"})
			case "deployment origin":
				service, err = ssopg.NewProviderSAMLRegistrationBrowserService(f.pool, config, browser, "https://other-sp.example.com", saml.ValidateRegistration)
			}
			if err != nil {
				t.Fatal(err)
			}
			if rejected, err := service.ProviderRegisterSaml(f.ctx, candidate); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(rejected, sso.ProviderRegisterSamlResult{}) {
				t.Fatal("changed SAML input or SP origin reused retained original custody", err)
			}
		})
	}
	assertSAMLRegistrationEffects(t, f, 1, 1, 1, 1)
	var retained []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT configuration_envelope FROM sso_providers.providers WHERE provider_id=$1`, out.Provider.ID).Scan(&retained); err != nil || !reflect.DeepEqual(original, retained) {
		t.Fatal("replay or conflict rewrote original SAML configuration", err)
	}
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": string(browser.TenantID), "organization": browser.OrganizationID, "provider": out.Provider.ID, "protocol": "saml", "purpose": "static-configuration", "version": "1"})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := envelope.ParseEnvelope(retained)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := config.Envelope.Decrypt(f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	var stored struct {
		IdP     sso.SAMLConfigurationSpec
		Origin  string
		Mapping sso.AttributeMappingSpec
		Domains []string
	}
	spec, _ := request.Configuration.Spec()
	mapping, _ := request.Mapping.Spec()
	if json.Unmarshal(plain, &stored) != nil || !reflect.DeepEqual(stored.IdP, spec) || stored.Origin != samlBrowserOrigin || stored.Mapping != mapping || !reflect.DeepEqual(stored.Domains, request.Domains) {
		t.Fatal("retained SAML configuration lost original IdP, deployment origin, mapping or pending domains")
	}
}

func TestNativeProviderSAMLRegistrationBrowserRequiresOriginalCustodyAndSelectedSecureValidator(t *testing.T) {
	f, config, browser, request, _ := newSAMLRegistrationBrowserFixture(t)
	var validations atomic.Int32
	validate := func(ctx context.Context, entity, endpoint string, pins [][]byte) error {
		validations.Add(1)
		return saml.ValidateRegistration(ctx, entity, endpoint, pins)
	}
	newService := func(b ssopg.ProviderRegistrationBrowserConfig) *ssopg.ProviderSAMLRegistrationBrowserService {
		t.Helper()
		service, err := ssopg.NewProviderSAMLRegistrationBrowserService(f.pool, config, b, samlBrowserOrigin, validate)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	missing := browser
	missing.CSRF = session.CSRFToken{}
	if denied, err := newService(missing).ProviderRegisterSaml(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(denied, sso.ProviderRegisterSamlResult{}) || validations.Load() != 0 {
		t.Fatal("unconfirmed original browser custody reached SAML validation", err)
	}
	invalid := request
	spec, _ := request.Configuration.Spec()
	spec.SigningCertificates = [][]byte{[]byte("controlled invalid certificate fixture")}
	var err error
	invalid.Configuration, err = sso.NewSAMLConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := newService(browser).ProviderRegisterSaml(f.ctx, invalid); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(denied, sso.ProviderRegisterSamlResult{}) {
		t.Fatal("browser accepted unvalidated SAML signing material", err)
	}
	assertSAMLRegistrationEffects(t, f, 0, 0, 0, 0)
	out, err := newService(browser).ProviderRegisterSaml(f.ctx, request)
	if err != nil || out.Provider.ID == "" || validations.Load() < 2 {
		t.Fatal("selected actual SAML validator did not precede registration", err)
	}
	currentToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := providerUpdateBrowserCSRF(f.ctx, f, browser.CSRFKeys[0], currentToken); err != nil {
		t.Fatal(err)
	}
	if denied, err := newService(browser).ProviderRegisterSaml(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(denied, sso.ProviderRegisterSamlResult{}) {
		t.Fatal("withdrawn original synchronizer disclosed historical SAML success", err)
	}
	browser.CSRF = currentToken
	if replay, err := newService(browser).ProviderRegisterSaml(f.ctx, request); err != nil || !reflect.DeepEqual(replay, out) {
		t.Fatal("current original session failed SAML receipt recovery", err)
	}
	browser.Authority = providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
		e, err := providerRegistrationBrowserOwner(ctx, dc, epoch)
		e.Decision.Outcome = authorization.Deny
		return e, err
	})
	before := validations.Load()
	for _, key := range []identity.IdempotencyKey{request.Key, enterpriseOAuthBrowserKey(t, "saml-after-withdrawal")} {
		candidate := request
		candidate.Key = key
		if denied, err := newService(browser).ProviderRegisterSaml(f.ctx, candidate); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(denied, sso.ProviderRegisterSamlResult{}) || validations.Load() != before {
			t.Fatal("withdrawn current org:sso-write reached SAML work or disclosure", err)
		}
	}
	assertSAMLRegistrationEffects(t, f, 1, 1, 1, 1)
}

func TestNativeProviderSAMLRegistrationBrowserDoesNotRecoverNeighborProtocolReceipts(t *testing.T) {
	f, config, browser, request, oidc := newSAMLRegistrationBrowserFixture(t)
	request.Key = oidc.Key
	first, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, oidc)
	if err != nil || first.Provider.Protocol != "oidc" {
		t.Fatal(err)
	}
	registered, err := samlRegistrationBrowserService(t, f, config, browser).ProviderRegisterSaml(f.ctx, request)
	if err != nil || registered.Provider.Protocol != "saml" || registered.Provider.ID == first.Provider.ID || registered.Completion.Binding.CommandID == first.Completion.Binding.CommandID {
		t.Fatal("SAML shared a neighboring original registration receipt", err)
	}
	if replay, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, oidc); err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatal("SAML selection reinterpreted original OIDC browser custody", err)
	}
	if replay, err := samlRegistrationBrowserService(t, f, config, browser).ProviderRegisterSaml(f.ctx, request); err != nil || !reflect.DeepEqual(replay, registered) {
		t.Fatal("SAML replay recovered another canonical protocol operation", err)
	}
	assertSAMLRegistrationEffects(t, f, 2, 2, 1, 2)
}
