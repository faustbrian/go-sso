package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func TestEnabledCredentialCutoverRequiresAwareCopy(t *testing.T) {
	for _, service := range []*ProviderCredentialsService{nil, {}, {base: &ProviderService{}, browserKey: true}, {base: &ProviderService{}, metadataApproval: &SAMLMetadataRefreshApproval{}}} {
		if selected, err := service.WithEnabledCredentialCutover(); !errors.Is(err, sso.ErrInvalidInput) || selected != nil {
			t.Fatal("unsupported credential service selected enabled cutover", err)
		}
	}
	original := &ProviderCredentialsService{base: &ProviderService{}}
	aware, err := original.WithEnabledCredentialCutover()
	if err != nil || aware == original || original.enabledCutover || !aware.enabledCutover {
		t.Fatal("enabled cutover selection did not leave the original service unchanged", err)
	}
	enabled, disabled, zero := sso.NewEnabledNoCredentialOverlapPolicy(), sso.NewNoCredentialOverlapPolicy(), sso.CredentialOverlapPolicy{}
	binding := func(protocol, purpose string) sso.CredentialReferenceContext {
		return sso.CredentialReferenceContext{Protocol: protocol, Purpose: purpose}
	}
	oidc, oauth2 := binding(providerProtocolOIDC, "client-secret"), binding(providerProtocolOAuth2, "client-secret")
	signer, pins := binding(providerProtocolSAML, sso.SAMLSigningCredentialPurpose), binding(providerProtocolSAML, sso.SAMLIDPSigningCertificatesPurpose)
	for _, c := range []struct {
		service *ProviderCredentialsService
		policy  sso.CredentialOverlapPolicy
		binding sso.CredentialReferenceContext
		want    bool
	}{
		{original, disabled, oidc, true},
		{original, enabled, oidc, false},
		{original, enabled, oauth2, false},
		{original, enabled, signer, false},
		{original, zero, oidc, false},
		{aware, disabled, oidc, true},
		{aware, disabled, pins, true},
		{aware, enabled, oidc, true},
		{aware, enabled, oauth2, true},
		{aware, enabled, signer, true},
		// IdP trust is never an installed credential; purposes must match.
		{aware, enabled, pins, false},
		{aware, enabled, binding(providerProtocolSAML, "client-secret"), false},
		{aware, enabled, binding(providerProtocolOAuth2, sso.SAMLSigningCredentialPurpose), false},
		{aware, enabled, binding("", ""), false},
		{aware, zero, oidc, false},
	} {
		if got := c.service.admitsOverlapPolicy(c.policy, c.binding); got != c.want {
			t.Fatal("overlap policy admission changed", c.service.enabledCutover, c.binding.Protocol, c.binding.Purpose, got)
		}
	}
	// Enabled cutover and approved metadata refresh are exclusive in both orders.
	saml := &ProviderCredentialsService{base: &ProviderService{samlValidator: func(context.Context, string, string, [][]byte) error { return nil }, samlOrigin: "https://sp.example"}}
	approval := SAMLMetadataRefreshApproval{ProviderID: "provider", ProviderVersion: 3, SHA256: [32]byte{1}}
	if _, err := saml.WithSAMLMetadataRefresh(approval); err != nil {
		t.Fatal("ordinary SAML service lost metadata refresh selection", err)
	}
	samlAware, err := saml.WithEnabledCredentialCutover()
	if err != nil {
		t.Fatal(err)
	}
	if refresh, err := samlAware.WithSAMLMetadataRefresh(approval); !errors.Is(err, sso.ErrInvalidInput) || refresh != nil {
		t.Fatal("enabled cutover copy also selected metadata refresh", err)
	}
	refresh, err := saml.WithSAMLMetadataRefresh(approval)
	if err != nil {
		t.Fatal(err)
	}
	if selected, err := refresh.WithEnabledCredentialCutover(); !errors.Is(err, sso.ErrInvalidInput) || selected != nil {
		t.Fatal("metadata refresh copy also selected enabled cutover", err)
	}
	request := sso.ProviderCredentialsRotateRequest{OverlapPolicy: enabled}
	// An unaware service refuses the enabled selection before any I/O.
	request.CommandID, request.ProviderID, request.ExpectedVersion = "01ARZ3NDEKTSV4RRFFQ69G5FAV", "provider", 3
	if out, err := original.ProviderCredentialsRotate(context.Background(), request); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
		t.Fatal("disabled-only credential service accepted enabled cutover", err)
	}
}

func TestEnabledCredentialCutoverHasDistinctOperationAndIntent(t *testing.T) {
	base := &ProviderService{updateOrganization: "organization", config: ProviderServiceConfig{PolicyID: "policy"}}
	original := &ProviderCredentialsService{base: base}
	aware, err := original.WithEnabledCredentialCutover()
	if err != nil {
		t.Fatal(err)
	}
	r := sso.ProviderCredentialsRotateRequest{CommandID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ProviderID: "provider", ExpectedVersion: 3, OverlapPolicy: sso.NewEnabledNoCredentialOverlapPolicy()}
	cutover := &ProviderCredentialsContributor{service: aware, request: r}
	if !cutover.cutsOverEnabledCredential() || !cutover.requiresEnabledProvider() || cutover.operation().SchemaID != "sso-enabled-static-credentials-no-overlap-v1" || cutover.operation().OperationID != credentialsOperation().OperationID {
		t.Fatal("enabled cutover did not select its own schema on the original operation")
	}
	for _, other := range []*ProviderCredentialsContributor{
		{service: original, request: r},
		{service: aware, request: sso.ProviderCredentialsRotateRequest{OverlapPolicy: sso.NewNoCredentialOverlapPolicy()}},
	} {
		if other.cutsOverEnabledCredential() || other.requiresEnabledProvider() || other.operation() != credentialsOperation() {
			t.Fatal("ordinary rotation selected enabled cutover")
		}
	}
	intent, err := aware.rotationIntent(r, []byte("opaque-credential"))
	if err != nil {
		t.Fatal(err)
	}
	ordinary := r
	ordinary.OverlapPolicy = sso.NewNoCredentialOverlapPolicy()
	previous, err := aware.rotationIntent(ordinary, []byte("opaque-credential"))
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := intent.Fields()
	previousFields, _ := previous.Fields()
	if reflect.DeepEqual(fields, previousFields) || overlapField(fields) != "enabled-immediate-cutover" || overlapField(previousFields) != "none" {
		t.Fatal("enabled cutover intent can collide with a disabled rotation command")
	}
}

func overlapField(fields []identity.FeatureField) string {
	for _, field := range fields {
		if field.Name == "overlap" {
			return field.Value.Text
		}
	}
	return ""
}

func TestEnabledCredentialCutoverBrowserSelectionIsExplicit(t *testing.T) {
	for _, service := range []*ProviderCredentialsBrowserService{nil, {}, {credentials: &ProviderCredentialsService{base: &ProviderService{}}}} {
		if selected, err := service.WithEnabledCredentialCutover(); !errors.Is(err, sso.ErrInvalidInput) || selected != nil {
			t.Fatal("non-browser or unbound service selected browser cutover", err)
		}
	}
	original := &ProviderCredentialsBrowserService{credentials: &ProviderCredentialsService{base: &ProviderService{}, browserKey: true}}
	aware, err := original.WithEnabledCredentialCutover()
	if err != nil || !aware.credentials.enabledCutover || !aware.credentials.browserKey || original.credentials.enabledCutover {
		t.Fatal("browser cutover selection changed the original service or lost browser custody", err)
	}
	enabled := sso.NewEnabledNoCredentialOverlapPolicy()
	client := sso.CredentialReferenceContext{Protocol: providerProtocolOIDC, Purpose: "client-secret"}
	if original.credentials.admitsOverlapPolicy(enabled, client) || !aware.credentials.admitsOverlapPolicy(enabled, client) {
		t.Fatal("browser cutover admission is not limited to the aware copy")
	}
	// The browser route itself accepts only OIDC references before any I/O.
	request := ProviderCredentialsBrowserRequest{ProviderID: "provider", ExpectedVersion: 3, OverlapPolicy: enabled}
	if out, err := aware.ProviderCredentialsRotate(context.Background(), request); !errors.Is(err, sso.ErrInvalidInput) || out.Active {
		t.Fatal("aware browser copy accepted a non-OIDC reference", err)
	}
}

func TestEnabledCredentialCutoverProtocolBrowserSelectionIsExplicit(t *testing.T) {
	browser := &ProviderCredentialsService{base: &ProviderService{}, browserKey: true}
	for _, invalid := range []*ProviderCredentialsService{nil, {}, {base: &ProviderService{}}} {
		if selected, err := (&ProviderCredentialsOAuth2BrowserService{credentials: invalid}).WithEnabledCredentialCutover(); !errors.Is(err, sso.ErrInvalidInput) || selected != nil {
			t.Fatal("non-browser OAuth2 service selected cutover", err)
		}
		if selected, err := (&ProviderCredentialsSAMLBrowserService{credentials: invalid}).WithEnabledCredentialCutover(); !errors.Is(err, sso.ErrInvalidInput) || selected != nil {
			t.Fatal("non-browser SAML service selected cutover", err)
		}
	}
	oauth2 := &ProviderCredentialsOAuth2BrowserService{credentials: browser}
	awareOAuth2, err := oauth2.WithEnabledCredentialCutover()
	if err != nil || !awareOAuth2.credentials.enabledCutover || oauth2.credentials.enabledCutover {
		t.Fatal("OAuth2 browser cutover changed the original service", err)
	}
	saml := &ProviderCredentialsSAMLBrowserService{credentials: browser}
	awareSAML, err := saml.WithEnabledCredentialCutover()
	if err != nil || !awareSAML.credentials.enabledCutover || saml.credentials.enabledCutover {
		t.Fatal("SAML browser cutover changed the original service", err)
	}
	// The protocol routes keep refusing foreign references before any I/O.
	enabled := sso.NewEnabledNoCredentialOverlapPolicy()
	request := ProviderCredentialsBrowserRequest{ProviderID: "provider", ExpectedVersion: 3, OverlapPolicy: enabled}
	if out, err := awareOAuth2.ProviderCredentialsRotate(context.Background(), request); !errors.Is(err, sso.ErrInvalidInput) || out.Active {
		t.Fatal("aware OAuth2 browser copy accepted a non-OAuth2 reference", err)
	}
	if out, err := awareSAML.ProviderCredentialsRotate(context.Background(), request); !errors.Is(err, sso.ErrInvalidInput) || out.Active {
		t.Fatal("aware SAML browser copy accepted a non-signer reference", err)
	}
}
