package sso_test

import (
	"fmt"
	"strings"
	"testing"
)

func longestDomain() string {
	label63 := strings.Repeat("a", 63)
	return label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 57) + ".com" // 253
}

func manyDomains() []string {
	domains := make([]string, 128)
	for i := range domains {
		domains[i] = fmt.Sprintf("d%d.example.com", i)
	}
	return domains
}

// OAuth and SAML registrations accept 128 pending domains and a 253-byte
// domain.
func TestRegistrationsAcceptTheirDomainBounds(t *testing.T) {
	if len(longestDomain()) != 253 {
		t.Fatal("the fixture domain is not 253 bytes")
	}
	for name, domains := range map[string][]string{"128 domains": manyDomains(), "a 253-byte domain": {longestDomain()}} {
		oauth := oauthRegistration(t)
		oauth.Domains = domains
		if err := oauth.ValidateConfiguration(); err != nil {
			t.Fatal("OAuth registration with", name, "was refused", err)
		}
		saml := samlRegistration(t)
		saml.Domains = domains
		if err := saml.ValidateConfiguration(); err != nil {
			t.Fatal("SAML registration with", name, "was refused", err)
		}
	}
}
