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
	enabled := sso.ProviderCredentialsRotateRequest{OverlapPolicy: sso.NewEnabledNoCredentialOverlapPolicy()}
	disabled := sso.ProviderCredentialsRotateRequest{OverlapPolicy: sso.NewNoCredentialOverlapPolicy()}
	for _, c := range []struct {
		service *ProviderCredentialsService
		request sso.ProviderCredentialsRotateRequest
		want    bool
	}{
		{original, disabled, true},
		{original, enabled, false},
		{original, sso.ProviderCredentialsRotateRequest{}, false},
		{aware, disabled, true},
		{aware, enabled, true},
		{aware, sso.ProviderCredentialsRotateRequest{}, false},
	} {
		if got := c.service.admitsOverlapPolicy(c.request); got != c.want {
			t.Fatal("overlap policy admission changed", c.service.enabledCutover, got)
		}
	}
	// An unaware service refuses the enabled selection before any I/O.
	enabled.CommandID, enabled.ProviderID, enabled.ExpectedVersion = "01ARZ3NDEKTSV4RRFFQ69G5FAV", "provider", 3
	if out, err := original.ProviderCredentialsRotate(context.Background(), enabled); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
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
