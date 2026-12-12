package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func samlBrowserInput(t *testing.T) ProviderSAMLRegistrationBrowserRequest {
	t.Helper()
	configuration, err := sso.NewSAMLConfiguration(sso.SAMLConfigurationSpec{EntityID: "urn:example:browser-idp", RedirectEndpoint: "https://idp.example.com/saml?tenant=original", SigningCertificates: [][]byte{{0x30, 0x01, 0x01}}})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 3, SubjectClaim: "NameID"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("original-browser-saml"))
	if err != nil {
		t.Fatal(err)
	}
	return ProviderSAMLRegistrationBrowserRequest{Configuration: configuration, Domains: []string{"example.com"}, Mapping: mapping, Key: key}
}

func TestProviderSAMLRegistrationBrowserRejectsUnselectedAndUsesRootConfigurationOwner(t *testing.T) {
	for _, service := range []*ProviderSAMLRegistrationBrowserService{nil, {}} {
		out, err := service.ProviderRegisterSaml(context.Background(), samlBrowserInput(t))
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderRegisterSamlResult{}) {
			t.Fatal("unselected SAML browser service acquired authority", err)
		}
	}
	request := samlBrowserInput(t)
	if err := request.configurationRequest().ValidateConfiguration(); err != nil {
		t.Fatal("root structural configuration required invented command custody", err)
	}
	if err := request.configurationRequest().Validate(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("SAML browser structural input supplied direct command authority", err)
	}
	request.Configuration = sso.SAMLConfiguration{}
	if err := request.configurationRequest().ValidateConfiguration(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("browser skipped the root SAML shape owner", err)
	}
}

func TestProviderSAMLRegistrationBrowserIntentBindsExactStaticConfiguration(t *testing.T) {
	s := &ProviderService{config: ProviderServiceConfig{PolicyID: "policy"}, updateOrganization: "organization"}
	configuration := []byte("canonical-static-saml-with-deployment-origin")
	intent, err := s.providerSAMLRegistrationBrowserIntent(configuration)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := intent.Fields()
	retry, err := s.providerSAMLRegistrationBrowserIntent(configuration)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := retry.Fields()
	if !reflect.DeepEqual(want, got) {
		t.Fatal("exact SAML configuration changed original initiating intent")
	}
	for _, field := range want {
		if field.Name == "command" {
			t.Fatal("browser SAML intent accepts a command selector")
		}
	}
	oidc, _ := s.providerRegistrationIntent(providerCommandInput{OrganizationID: "organization"}, configuration, true)
	oauth, _ := s.providerOAuthRegistrationBrowserIntent(configuration)
	for _, other := range []identity.RequestIntent{oidc, oauth} {
		fields, _ := other.Fields()
		if reflect.DeepEqual(want, fields) {
			t.Fatal("SAML browser intent shared another protocol profile")
		}
	}
	changed, _ := s.providerSAMLRegistrationBrowserIntent([]byte("changed-static-saml"))
	changedFields, _ := changed.Fields()
	if reflect.DeepEqual(want, changedFields) {
		t.Fatal("changed SAML input retained the original browser intent")
	}
}

func TestProviderSAMLRegistrationBrowserCustodyRedactsImplicitRepresentations(t *testing.T) {
	for _, value := range []any{samlBrowserInput(t), ProviderSAMLRegistrationBrowserService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("browser SAML custody acquired JSON representation", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("browser SAML custody acquired text representation", err)
		}
		if text := fmt.Sprintf("%+v", value); !strings.Contains(text, "redacted") || strings.Contains(text, "example.com") {
			t.Fatal("browser SAML diagnostics disclosed input")
		}
	}
}
