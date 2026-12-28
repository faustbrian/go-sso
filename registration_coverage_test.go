package sso_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

// SAML configuration refuses an entity ID without a scheme, a URN with a bad
// escape or no namespace, and a Redirect endpoint with a control byte or an
// unparsable fixed query.
func TestSAMLConfigurationEntityAndEndpointRefusals(t *testing.T) {
	for name, mutate := range map[string]func(*sso.SAMLConfigurationSpec){
		"entity without a scheme":   func(s *sso.SAMLConfigurationSpec) { s.EntityID = "idp.example" },
		"URN with a bad escape":     func(s *sso.SAMLConfigurationSpec) { s.EntityID = "urn:example:%zz" },
		"URN without a namespace":   func(s *sso.SAMLConfigurationSpec) { s.EntityID = "urn:example" },
		"endpoint with a space":     func(s *sso.SAMLConfigurationSpec) { s.RedirectEndpoint = "https://idp.example/SAML Login" },
		"endpoint with a bad query": func(s *sso.SAMLConfigurationSpec) { s.RedirectEndpoint = "https://idp.example/SAML?tenant=%zz" },
	} {
		spec := samlRegistrationSpec()
		mutate(&spec)
		if _, err := sso.NewSAMLConfiguration(spec); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("a SAML configuration with", name, "was accepted", err)
		}
	}
}

// A zero route request and an out-of-shape route binding are refused, and a
// selection over more than 128 routes is a conflict.
func TestDomainRouteRefusals(t *testing.T) {
	if _, err := (sso.DomainRouteRequest{}).Bindings(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero route request had bindings", err)
	}
	if _, err := sso.NewSAMLDomainRoute(sso.DomainRouteBinding{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero route binding was accepted", err)
	}
	request, err := sso.NewDomainRouteRequest("tenant", "example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sso.SelectDomainRoute(request, "", make([]sso.DomainRoute, 129), time.Now()); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("a selection over 129 routes was not a conflict", err)
	}
}

// Recovery exclusion sets of different sizes never match.
func TestSameRecoveryExclusionsSizes(t *testing.T) {
	if sso.SameRecoveryExclusions(nil, []sso.RecoveryExclusion{{}}) {
		t.Fatal("recovery exclusion sets of different sizes matched")
	}
}

// Metadata ingress needs the SAML metadata purpose.
func TestMetadataEncryptionContextRequiresTheMetadataPurpose(t *testing.T) {
	if _, err := (sso.CredentialReferenceContext{Protocol: "oidc"}).MetadataEncryptionContext(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a non-SAML metadata context was built", err)
	}
}
