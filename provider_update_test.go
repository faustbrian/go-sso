package sso_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestStaticOIDCUpdateConfigurationIsExplicitAndRedacted(t *testing.T) {
	if _, err := sso.NewStaticOIDCProviderConfiguration(sso.OIDCStaticMetadata{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("zero metadata selected update profile", err)
	}
	if _, err := (sso.TypedProviderConfiguration{}).StaticOIDC(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("zero configuration projected metadata", err)
	}
	spec := sso.OIDCStaticMetadataSpec{Issuer: "https://update.example.com", AuthorizationEndpoint: "https://update.example.com/authorize", TokenEndpoint: "https://update.example.com/token", JWKSURI: "https://update.example.com/keys"}
	metadata, err := sso.NewOIDCStaticMetadata(spec)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := sso.NewStaticOIDCProviderConfiguration(metadata)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := configuration.StaticOIDC()
	if err != nil {
		t.Fatal(err)
	}
	actual, err := projection.Spec()
	if err != nil || actual != spec {
		t.Fatal("update configuration changed explicit locations", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, configuration), spec.Issuer) {
			t.Fatal("update configuration formatted endpoint")
		}
	}
	if _, err = json.Marshal(configuration); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("implicit update configuration serialization admitted", err)
	}
}

func TestStaticOAuth2UpdateConfigurationIsExplicitAndDisjoint(t *testing.T) {
	endpoint := func(path string) url.URL {
		return url.URL{Scheme: "https", Host: "update.example.com", Path: path}
	}
	spec := sso.StaticOAuth2ProviderConfiguration{AuthorizationEndpoint: endpoint("/authorize"), TokenEndpoint: endpoint("/token"), IdentityEndpoint: endpoint("/identity"), RevocationEndpoint: endpoint("/revoke")}
	configuration, err := sso.NewStaticOAuth2ProviderConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := configuration.StaticOAuth2()
	if err != nil || actual != spec {
		t.Fatal("explicit OAuth endpoints changed", err)
	}
	if _, err := configuration.StaticOIDC(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("OAuth configuration projected as OIDC", err)
	}
	metadata, _ := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: "https://oidc.example.com", AuthorizationEndpoint: "https://oidc.example.com/authorize", TokenEndpoint: "https://oidc.example.com/token", JWKSURI: "https://oidc.example.com/keys"})
	oidc, _ := sso.NewStaticOIDCProviderConfiguration(metadata)
	if _, err := oidc.StaticOAuth2(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("OIDC configuration projected as OAuth", err)
	}
	if _, err := (sso.TypedProviderConfiguration{}).StaticOAuth2(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("zero configuration selected OAuth", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, configuration), "update.example.com") {
			t.Fatal("OAuth configuration formatted endpoints")
		}
	}
	if _, err := json.Marshal(configuration); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("OAuth configuration serialized implicitly", err)
	}
	for _, name := range []string{"zero", "http", "identity-token", "identity-authorize", "query", "revocation", "raw-path"} {
		t.Run(name, func(t *testing.T) {
			invalid := spec
			switch name {
			case "zero":
				invalid = sso.StaticOAuth2ProviderConfiguration{}
			case "http":
				invalid.TokenEndpoint.Scheme = "http"
			case "identity-token":
				invalid.IdentityEndpoint = invalid.TokenEndpoint
			case "identity-authorize":
				invalid.IdentityEndpoint = invalid.AuthorizationEndpoint
			case "query":
				invalid.IdentityEndpoint.RawQuery = "access_token=forbidden"
			case "revocation":
				invalid.RevocationEndpoint.Scheme = "http"
			case "raw-path":
				invalid.TokenEndpoint.RawPath = "/different"
			}
			if _, err := sso.NewStaticOAuth2ProviderConfiguration(invalid); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("invalid OAuth endpoint configuration selected", err)
			}
		})
	}
}
