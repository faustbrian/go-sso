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
	for _, c := range []struct {
		service  *ProviderCredentialsService
		policy   sso.CredentialOverlapPolicy
		protocol string
		want     bool
	}{
		{original, disabled, providerProtocolOIDC, true},
		{original, enabled, providerProtocolOIDC, false},
		{original, zero, providerProtocolOIDC, false},
		{aware, disabled, providerProtocolOIDC, true},
		{aware, disabled, providerProtocolSAML, true},
		{aware, enabled, providerProtocolOIDC, true},
		// Only the proven OIDC client-secret cutover is selected.
		{aware, enabled, providerProtocolOAuth2, false},
		{aware, enabled, providerProtocolSAML, false},
		{aware, enabled, "", false},
		{aware, zero, providerProtocolOIDC, false},
	} {
		if got := c.service.admitsOverlapPolicy(c.policy, c.protocol); got != c.want {
			t.Fatal("overlap policy admission changed", c.service.enabledCutover, c.protocol, got)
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
	if original.credentials.admitsOverlapPolicy(enabled, providerProtocolOIDC) || !aware.credentials.admitsOverlapPolicy(enabled, providerProtocolOIDC) {
		t.Fatal("browser cutover admission is not limited to the aware copy")
	}
	for _, protocol := range []string{providerProtocolOAuth2, providerProtocolSAML, ""} {
		if aware.credentials.admitsOverlapPolicy(enabled, protocol) {
			t.Fatal("aware browser copy admitted enabled cutover for a non-OIDC protocol", protocol)
		}
	}
	// The browser route itself accepts only OIDC references before any I/O.
	request := ProviderCredentialsBrowserRequest{ProviderID: "provider", ExpectedVersion: 3, OverlapPolicy: enabled}
	if out, err := aware.ProviderCredentialsRotate(context.Background(), request); !errors.Is(err, sso.ErrInvalidInput) || out.Active {
		t.Fatal("aware browser copy accepted a non-OIDC reference", err)
	}
}
