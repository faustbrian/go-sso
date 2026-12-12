package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

func TestProviderRegistrationBrowserRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderRegistrationBrowserService{nil, {}} {
		out, err := service.ProviderRegisterOidc(context.Background(), ProviderRegistrationBrowserRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderRegisterOidcResult{}) {
			t.Fatal("unselected browser service acquired provider registration authority", err)
		}
	}
}

func TestProviderRegistrationBrowserCustodyCannotBeSerialized(t *testing.T) {
	for _, value := range []any{ProviderRegistrationBrowserConfig{}, &ProviderRegistrationBrowserService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("original browser registration custody acquired JSON representation", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("original browser registration custody acquired text representation", err)
		}
		if got := fmt.Sprintf("%+v", value); got != "sso.postgres.ProviderRegistrationBrowserConfig(redacted)" && got != "sso.postgres.ProviderRegistrationBrowserService(redacted)" {
			t.Fatal("original browser registration custody acquired diagnostic representation")
		}
	}
}

func TestProviderRegistrationIntentPreservesDirectCommandAndSeparatesBrowser(t *testing.T) {
	r := providerCommandInput{CommandID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "organization"}
	s := &ProviderService{config: ProviderServiceConfig{PolicyID: "policy"}}
	configuration := []byte("canonical-static-metadata")
	digest := sha256.Sum256(configuration)
	want, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "organization"}},
		{Name: "command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.CommandID)}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "policy"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	direct, err := s.providerRegistrationIntent(r, configuration, false)
	if err != nil {
		t.Fatal(err)
	}
	wantFields, _ := want.Fields()
	gotFields, _ := direct.Fields()
	if !reflect.DeepEqual(gotFields, wantFields) {
		t.Fatal("original direct registration intent bytes changed")
	}
	browser, err := s.providerRegistrationIntent(r, configuration, true)
	if err != nil {
		t.Fatal(err)
	}
	browserFields, _ := browser.Fields()
	if reflect.DeepEqual(browserFields, wantFields) {
		t.Fatal("browser registration admitted a caller-selected command")
	}
	r.CommandID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	retry, err := s.providerRegistrationIntent(r, configuration, true)
	if err != nil {
		t.Fatal(err)
	}
	retryFields, _ := retry.Fields()
	if !reflect.DeepEqual(browserFields, retryFields) {
		t.Fatal("server command allocation changed browser semantic intent")
	}
	for _, field := range browserFields {
		if field.Name == "command" {
			t.Fatal("browser canonical intent contains a command selector")
		}
	}
	changed, err := s.providerRegistrationIntent(r, []byte("different-static-metadata"), true)
	if err != nil {
		t.Fatal(err)
	}
	changedFields, _ := changed.Fields()
	if reflect.DeepEqual(changedFields, browserFields) {
		t.Fatal("changed static metadata retained the original browser intent")
	}
}

func TestProviderRegistrationBrowserCommandBindingUsesCoordinatorOnly(t *testing.T) {
	const candidate identity.CommandID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	const winner identity.CommandID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	p := &ProviderContributor{browserRegistration: &ProviderRegistrationBrowserService{}}
	p.bindProviderRegistrationBrowserCommand(kernel.RequestKeyPreparationBinding{Admission: kernel.RequestKeyAdmission{CommandID: candidate}})
	if p.request.CommandID != candidate {
		t.Fatal("browser registration did not use coordinator command admission")
	}
	p.bindProviderRegistrationBrowserCommand(kernel.RequestKeyPreparationBinding{Admission: kernel.RequestKeyAdmission{CommandID: winner}})
	if p.request.CommandID != winner {
		t.Fatal("racing registration candidate did not recover retained winner")
	}
	p.browserRegistration = nil
	p.bindProviderRegistrationBrowserCommand(kernel.RequestKeyPreparationBinding{Admission: kernel.RequestKeyAdmission{CommandID: candidate}})
	if p.request.CommandID != winner {
		t.Fatal("browser command binding changed direct command correlation")
	}
}
