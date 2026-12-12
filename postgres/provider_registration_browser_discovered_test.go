package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func discoveredRegistrationInput(t *testing.T) ProviderRegistrationDiscoveredBrowserRequest {
	t.Helper()
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("discovered-original-key"))
	if err != nil {
		t.Fatal(err)
	}
	return ProviderRegistrationDiscoveredBrowserRequest{Issuer: "https://issuer.example.com/Tenant", DiscoveryURL: url.URL{Scheme: "https", Host: "metadata.example.com", Path: "/selected.json", RawQuery: "revision=original"}, Domains: []string{"example.com", "second.example.com"}, Mapping: mapping, Key: key}
}

func TestProviderRegistrationDiscoveredIntentBindsOriginalSelectionWithoutResolvedDocument(t *testing.T) {
	service := &ProviderService{config: ProviderServiceConfig{PolicyID: "provider-policy"}, updateOrganization: "organization"}
	request := discoveredRegistrationInput(t)
	original, err := service.providerRegistrationDiscoveredIntent(request)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := original.Fields()
	retry, err := service.providerRegistrationDiscoveredIntent(request)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := retry.Fields()
	if !reflect.DeepEqual(got, want) {
		t.Fatal("exact discovery selection changed its canonical intent")
	}
	for _, boundary := range []string{"issuer", "source", "domains", "mapping"} {
		t.Run(boundary, func(t *testing.T) {
			changed := request
			switch boundary {
			case "issuer":
				changed.Issuer += "/"
			case "source":
				changed.DiscoveryURL.RawQuery = "revision=changed"
			case "domains":
				changed.Domains = []string{"other.example.com"}
			case "mapping":
				changed.Mapping, err = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 2, SubjectClaim: "sub"})
			}
			if err != nil {
				t.Fatal(err)
			}
			intent, err := service.providerRegistrationDiscoveredIntent(changed)
			if err != nil {
				t.Fatal(err)
			}
			fields, _ := intent.Fields()
			if reflect.DeepEqual(fields, want) {
				t.Fatal("changed initiating selection reused the discovery intent")
			}
		})
	}
	static, err := service.providerRegistrationIntent(providerCommandInput{OrganizationID: "organization"}, []byte("static-configuration"), true)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := static.Fields()
	if reflect.DeepEqual(fields, want) {
		t.Fatal("static and discovered browser registration share an intent")
	}
}

func TestProviderRegistrationDiscoveredRejectsUnselectedAndInvalidInput(t *testing.T) {
	for _, service := range []*ProviderRegistrationDiscoveredBrowserService{nil, {}} {
		out, err := service.ProviderRegisterOidc(t.Context(), discoveredRegistrationInput(t))
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderRegisterOidcResult{}) {
			t.Fatal("unselected discovery service was admitted", err)
		}
	}
	request := discoveredRegistrationInput(t)
	if err := validateProviderRegistrationDiscoveredShape("organization", request); err != nil {
		t.Fatal(err)
	}
	for _, boundary := range []string{"issuer", "source", "fragment", "domains", "mapping"} {
		t.Run(boundary, func(t *testing.T) {
			changed := request
			switch boundary {
			case "issuer":
				changed.Issuer += "?other=issuer"
			case "source":
				changed.DiscoveryURL.Scheme = "http"
			case "fragment":
				changed.DiscoveryURL.Fragment = "other"
			case "domains":
				changed.Domains = []string{"Example.com"}
			case "mapping":
				changed.Mapping = sso.AttributeMapping{}
			}
			if err := validateProviderRegistrationDiscoveredShape("organization", changed); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("invalid discovery selection was accepted", err)
			}
		})
	}
}

func TestProviderRegistrationDiscoveredStoredCustodyRestoresOriginalConfiguration(t *testing.T) {
	request := discoveredRegistrationInput(t)
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: request.Issuer, AuthorizationEndpoint: request.Issuer + "/authorize", TokenEndpoint: request.Issuer + "/token", JWKSURI: request.Issuer + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := metadata.Spec()
	mapping, _ := request.Mapping.Spec()
	configuration, _ := json.Marshal(providerConfiguration{Metadata: spec, Mapping: mapping, Domains: request.Domains})
	binding := providerStoredBinding{RecordID: "original-provider"}
	plain, _ := json.Marshal(storedProviderDiscoveredRegistrationBinding{Binding: binding, Configuration: configuration})
	contributor := &ProviderContributor{request: providerCommandInput{OrganizationID: "organization", Issuer: request.Issuer, Domains: request.Domains, Mapping: request.Mapping}, discoveredRegistration: &providerRegistrationDiscovered{}}
	original, err := contributor.restoreDiscoveredRegistrationBinding(plain)
	if err != nil || original.RecordID != "original-provider" || !reflect.DeepEqual(contributor.configuration, configuration) {
		t.Fatal("original discovery ciphertext did not restore the resolved configuration", err)
	}
	wrong := spec
	wrong.Issuer += "/different"
	changed, _ := json.Marshal(providerConfiguration{Metadata: wrong, Mapping: mapping, Domains: request.Domains})
	plain, _ = json.Marshal(storedProviderDiscoveredRegistrationBinding{Binding: binding, Configuration: changed})
	if _, err := contributor.restoreDiscoveredRegistrationBinding(plain); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("stored configuration drift was accepted", err)
	}
}

func TestProviderRegistrationDiscoveredPreparationBoundFitsEncodedEnvelope(t *testing.T) {
	static := (&ProviderContributor{}).preparationMaximumBytes()
	discovered := (&ProviderContributor{discoveredRegistration: &providerRegistrationDiscovered{}}).preparationMaximumBytes()
	frame, err := json.Marshal(providerPreparationOutput{
		Generation: ^uint64(0), Commitment: [32]byte{255},
		Configuration: make([]byte, providerConfigurationEnvelopeMaximumBytes),
	})
	if err != nil || static != providerLegacyPreparationMaximumBytes || len(frame) <= static || len(frame) > discovered {
		t.Fatal("discovered journal must fit the largest accepted encrypted configuration without changing static bounds", err)
	}
}

func TestProviderRegistrationDiscoveredCustodyRedactsImplicitRepresentations(t *testing.T) {
	value := ProviderRegistrationDiscoveredBrowserService{}
	if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("discovered browser service serialized its custody", err)
	}
	if _, err := value.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("discovered browser service text serialized its custody", err)
	}
	if fmt.Sprintf("%+v", value) != "sso.postgres.ProviderRegistrationDiscoveredBrowserService(redacted)" {
		t.Fatal("discovered service diagnostics exposed custody")
	}
}

type nilRegistrationMetadataResolver struct{}

func (*nilRegistrationMetadataResolver) ResolveOIDCRegistrationMetadata(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
	return sso.OIDCStaticMetadata{}, nil
}
