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

func oauthBrowserInput(t *testing.T) ProviderOAuthRegistrationBrowserRequest {
	t.Helper()
	proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 1, Issuer: "https://oauth.example.com/Exact", SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailBooleanClaim})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 2, SubjectClaim: "sub", EmailClaim: "email", VerifiedEmailClaim: "verified"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("oauth-browser-original"))
	if err != nil {
		t.Fatal(err)
	}
	return ProviderOAuthRegistrationBrowserRequest{AuthorizationEndpoint: url.URL{Scheme: "https", Host: "oauth.example.com", Path: "/authorize"}, TokenEndpoint: url.URL{Scheme: "https", Host: "oauth.example.com", Path: "/token"}, IdentityEndpoint: url.URL{Scheme: "https", Host: "oauth.example.com", Path: "/identity"}, IdentityProofPolicy: proof, Domains: []string{"example.com"}, Mapping: mapping, Key: key}
}

func TestProviderOAuthRegistrationBrowserRejectsUnselectedAndUsesRootConfigurationOwner(t *testing.T) {
	for _, service := range []*ProviderOAuthRegistrationBrowserService{nil, {}} {
		out, err := service.ProviderRegisterOauth(context.Background(), oauthBrowserInput(t))
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderRegisterOauthResult{}) {
			t.Fatal("unselected OAuth2 browser service acquired authority", err)
		}
	}
	r := oauthBrowserInput(t)
	if err := r.configurationRequest().ValidateConfiguration(); err != nil {
		t.Fatal(err)
	}
	if err := r.configurationRequest().Validate(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("browser configuration invented direct command custody", err)
	}
	r.IdentityEndpoint = r.TokenEndpoint
	if err := r.configurationRequest().ValidateConfiguration(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("browser bypassed root OAuth2 identity endpoint validation", err)
	}
	r = oauthBrowserInput(t)
	r.Mapping, _ = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub", EmailClaim: "email"})
	if err := r.configurationRequest().ValidateConfiguration(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("browser bypassed root proof/mapping validation", err)
	}
}

func TestProviderOAuthRegistrationBrowserIntentIsOriginalProtocolSpecificConfiguration(t *testing.T) {
	s := &ProviderService{config: ProviderServiceConfig{PolicyID: "policy"}, updateOrganization: "organization"}
	configuration := []byte("exact-oauth2-configuration")
	original, err := s.providerOAuthRegistrationBrowserIntent(configuration)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := original.Fields()
	retry, err := s.providerOAuthRegistrationBrowserIntent(configuration)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := retry.Fields()
	if !reflect.DeepEqual(want, got) {
		t.Fatal("exact OAuth2 browser configuration changed initiating intent")
	}
	oidc, _ := s.providerRegistrationIntent(providerCommandInput{OrganizationID: "organization"}, configuration, true)
	oidcFields, _ := oidc.Fields()
	if reflect.DeepEqual(want, oidcFields) {
		t.Fatal("OAuth2 browser intent reused the OIDC transport profile")
	}
	for _, field := range want {
		if field.Name == "command" {
			t.Fatal("OAuth2 browser initiating intent accepts a command selector")
		}
	}
	changed, _ := s.providerOAuthRegistrationBrowserIntent([]byte("changed-oauth2-configuration"))
	changedFields, _ := changed.Fields()
	if reflect.DeepEqual(changedFields, want) {
		t.Fatal("changed static OAuth2 configuration reused original intent")
	}
}

func TestProviderOAuthRegistrationBrowserRedactsRequestAndService(t *testing.T) {
	for _, value := range []any{oauthBrowserInput(t), ProviderOAuthRegistrationBrowserService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("serialized browser OAuth2 custody", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("text serialized browser OAuth2 custody", err)
		}
		if text := fmt.Sprintf("%+v", value); text == "" || !containsRedaction(text) {
			t.Fatal("browser OAuth2 diagnostics disclosed configuration")
		}
	}
}

func containsRedaction(value string) bool {
	return value == "sso.postgres.ProviderOAuthRegistrationBrowserRequest(redacted)" || value == "sso.postgres.ProviderOAuthRegistrationBrowserService(redacted)"
}
